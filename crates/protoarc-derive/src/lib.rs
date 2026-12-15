//! `#[derive(Schema)]`: a protobuf schema from a Rust struct or enum. The runtime half, and
//! the documentation of what is mapped and refused, is `protoarc-schema`; this crate only
//! reads the type and writes code that names `::protoarc_schema::__private`.

use proc_macro::TokenStream;
use proc_macro2::{Span, TokenStream as Tokens};
use quote::{format_ident, quote};
use syn::ext::IdentExt as _;
use syn::spanned::Spanned as _;
use syn::{
    Attribute, Data, DeriveInput, Error, Expr, ExprLit, Fields, GenericArgument, Ident, Lit,
    LitInt, LitStr, PathArguments, Type, Visibility, parse_macro_input,
};

/// The largest protobuf field number, and the band protobuf reserves for itself.
const MAX_FIELD_NUMBER: u64 = (1 << 29) - 1;
const RESERVED_FIELD_NUMBERS: std::ops::RangeInclusive<u64> = 19_000..=19_999;

#[proc_macro_derive(Schema, attributes(schema))]
pub fn derive_schema(input: TokenStream) -> TokenStream {
    let input = parse_macro_input!(input as DeriveInput);
    match expand(&input) {
        Ok(tokens) => tokens.into(),
        Err(error) => error.to_compile_error().into(),
    }
}

// ── Reading the type ───────────────────────────────────────────────────────────────────────

/// `#[schema(...)]` keys on one item.
#[derive(Default)]
struct SchemaAttr {
    name: Option<LitStr>,
    tag: Option<LitInt>,
    oneof: Option<LitStr>,
}

fn schema_attr(attrs: &[Attribute], allowed: &[&str]) -> syn::Result<SchemaAttr> {
    let mut out = SchemaAttr::default();
    for attr in attrs.iter().filter(|a| a.path().is_ident("schema")) {
        attr.parse_nested_meta(|meta| {
            let key = meta
                .path
                .get_ident()
                .map(Ident::to_string)
                .unwrap_or_default();
            if !allowed.contains(&key.as_str()) {
                return Err(meta.error(format!(
                    "unknown #[schema] key here; expected one of: {}",
                    allowed.join(", ")
                )));
            }
            match key.as_str() {
                "name" => out.name = Some(meta.value()?.parse()?),
                "tag" => out.tag = Some(meta.value()?.parse()?),
                "oneof" => out.oneof = Some(meta.value()?.parse()?),
                _ => unreachable!("checked against allowed"),
            }
            Ok(())
        })?;
    }
    Ok(out)
}

fn docs(attrs: &[Attribute]) -> Vec<String> {
    let mut lines = Vec::new();
    for attr in attrs.iter().filter(|a| a.path().is_ident("doc")) {
        if let syn::Meta::NameValue(nv) = &attr.meta
            && let Expr::Lit(ExprLit {
                lit: Lit::Str(text),
                ..
            }) = &nv.value
        {
            lines.extend(text.value().split('\n').map(str::to_owned));
        }
    }
    lines
}

fn field_tag(attrs: &[Attribute], span: Span, what: &str) -> syn::Result<u32> {
    let attr = schema_attr(attrs, &["tag"])?;
    let Some(tag) = attr.tag else {
        return Err(Error::new(
            span,
            format!(
                "{what} needs #[schema(tag = N)]: field numbers are published, so the derive never assigns one"
            ),
        ));
    };
    let value: u64 = tag.base10_parse()?;
    if value == 0 || value > MAX_FIELD_NUMBER {
        return Err(Error::new(
            tag.span(),
            format!("a field number is from 1 to {MAX_FIELD_NUMBER}"),
        ));
    }
    if RESERVED_FIELD_NUMBERS.contains(&value) {
        return Err(Error::new(
            tag.span(),
            "field numbers 19000 to 19999 are reserved by protobuf",
        ));
    }
    Ok(value as u32)
}

/// One element's Rust type, as the derive classifies it.
#[derive(Clone)]
enum Element {
    /// `u32` `u64` `i32` `i64` `bool` `String`: a path to it ends there.
    Scalar(Type),
    /// `Vec<u8>`: `bytes`.
    Bytes,
    /// Anything else: a derived message or enum, which has its own path builder.
    Derived(Type),
}

impl Element {
    fn rust_type(&self) -> Tokens {
        match self {
            Element::Scalar(ty) | Element::Derived(ty) => quote!(#ty),
            Element::Bytes => quote!(::std::vec::Vec<u8>),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Cardinality {
    Singular,
    Optional,
    Repeated,
}

/// The single generic argument of `Option<..>` or `Vec<..>`.
fn only_argument(arguments: &PathArguments, span: Span) -> syn::Result<&Type> {
    if let PathArguments::AngleBracketed(args) = arguments
        && args.args.len() == 1
        && let Some(GenericArgument::Type(inner)) = args.args.first()
    {
        return Ok(inner);
    }
    Err(Error::new(span, "expected exactly one type argument"))
}

fn last_segment(ty: &Type) -> Option<&syn::PathSegment> {
    match ty {
        Type::Path(p) if p.qself.is_none() => p.path.segments.last(),
        _ => None,
    }
}

fn is_u8(ty: &Type) -> bool {
    last_segment(ty).is_some_and(|s| s.ident == "u8" && s.arguments.is_none())
}

/// The refusal for a type the derive does not map, naming what to write instead.
fn refusal(ty: &Type) -> Option<String> {
    let message = match ty {
        Type::Reference(_) => {
            "references are not supported: own the value (String, Vec<u8>, or a #[derive(Schema)] type)"
        }
        Type::Tuple(_) => {
            "tuples are not supported: declare a #[derive(Schema)] struct with a tag on each field"
        }
        Type::Array(_) | Type::Slice(_) => "arrays and slices are not supported: use Vec<T>",
        Type::Path(_) => {
            let segment = last_segment(ty)?;
            match segment.ident.to_string().as_str() {
                "f32" | "f64" => {
                    "floating-point fields are refused: floats break content addressing; use an integer in fixed units (for example parts per billion)"
                }
                "u8" | "u16" => "use u32: protobuf has no 8- or 16-bit integer",
                "i8" | "i16" => "use i32: protobuf has no 8- or 16-bit integer",
                "u128" | "i128" => {
                    "protobuf has no 128-bit integer: use two u64 fields or big-endian bytes (Vec<u8>)"
                }
                "usize" | "isize" => "use u64 or i64: usize and isize depend on the platform",
                "char" => "use String or u32",
                "HashMap" | "BTreeMap" | "IndexMap" => {
                    "maps are not supported yet: use Vec<Entry> with a #[derive(Schema)] entry struct"
                }
                "HashSet" | "BTreeSet" => "sets are not supported: use Vec<T>",
                "Box" | "Rc" | "Arc" | "Cow" => {
                    "smart pointers are not supported: use the value type directly"
                }
                _ => return None,
            }
        }
        _ => "this type has no protobuf form here",
    };
    Some(message.to_owned())
}

fn element(ty: &Type) -> syn::Result<Element> {
    if let Some(message) = refusal(ty) {
        return Err(Error::new(ty.span(), message));
    }
    let Some(segment) = last_segment(ty) else {
        return Err(Error::new(ty.span(), "this type has no protobuf form here"));
    };
    let name = segment.ident.to_string();
    match name.as_str() {
        "Option" => Err(Error::new(
            ty.span(),
            "Option is only allowed as the field's outer type: Option<Option<T>> and Vec<Option<T>> have no protobuf form",
        )),
        "Vec" => {
            let inner = only_argument(&segment.arguments, ty.span())?;
            if is_u8(inner) {
                Ok(Element::Bytes)
            } else {
                Err(Error::new(
                    ty.span(),
                    "nested lists have no protobuf form: wrap the inner list in a #[derive(Schema)] struct",
                ))
            }
        }
        "u32" | "u64" | "i32" | "i64" | "bool" | "String" if segment.arguments.is_none() => {
            Ok(Element::Scalar(ty.clone()))
        }
        _ if !segment.arguments.is_none() => Err(Error::new(
            ty.span(),
            "generic types are not supported: use a concrete #[derive(Schema)] type",
        )),
        _ => Ok(Element::Derived(ty.clone())),
    }
}

fn classify(ty: &Type) -> syn::Result<(Cardinality, Element)> {
    let ty = match ty {
        Type::Paren(p) => &*p.elem,
        Type::Group(g) => &*g.elem,
        other => other,
    };
    if let Some(segment) = last_segment(ty) {
        match segment.ident.to_string().as_str() {
            "Option" => {
                let inner = only_argument(&segment.arguments, ty.span())?;
                if let Some(s) = last_segment(inner)
                    && s.ident == "Vec"
                    && !only_argument(&s.arguments, inner.span()).is_ok_and(is_u8)
                {
                    return Err(Error::new(
                        ty.span(),
                        "Option<Vec<T>> has no protobuf form (a repeated field has no presence): use Vec<T>",
                    ));
                }
                return Ok((Cardinality::Optional, element(inner)?));
            }
            "Vec" => {
                let inner = only_argument(&segment.arguments, ty.span())?;
                if is_u8(inner) {
                    return Ok((Cardinality::Singular, Element::Bytes));
                }
                return Ok((Cardinality::Repeated, element(inner)?));
            }
            _ => {}
        }
    }
    Ok((Cardinality::Singular, element(ty)?))
}

/// A field of a struct or of a data enum's variant.
struct FieldSpec {
    ident: Ident,
    proto_name: String,
    tag: u32,
    cardinality: Cardinality,
    element: Element,
    docs: Vec<String>,
}

fn named_fields(fields: &Fields, owner: &str) -> syn::Result<Vec<FieldSpec>> {
    let named = match fields {
        Fields::Named(named) => named,
        Fields::Unnamed(_) => {
            return Err(Error::new(
                fields.span(),
                format!(
                    "{owner}: tuple fields are not supported; name each field and give it #[schema(tag = N)]"
                ),
            ));
        }
        Fields::Unit => return Ok(Vec::new()),
    };
    let mut specs: Vec<FieldSpec> = Vec::new();
    for field in &named.named {
        let ident = field.ident.clone().expect("named field");
        let tag = field_tag(&field.attrs, ident.span(), &format!("field `{ident}`"))?;
        if let Some(other) = specs.iter().find(|s| s.tag == tag) {
            return Err(Error::new(
                ident.span(),
                format!("tag {tag} is already used by field `{}`", other.ident),
            ));
        }
        let (cardinality, element) = classify(&field.ty)?;
        specs.push(FieldSpec {
            proto_name: ident.unraw().to_string(),
            ident,
            tag,
            cardinality,
            element,
            docs: docs(&field.attrs),
        });
    }
    Ok(specs)
}

// ── Names ──────────────────────────────────────────────────────────────────────────────────

/// `PoolSeries` → `pool_series`, `HTTPServer` → `http_server`.
fn snake_case(name: &str) -> String {
    let chars: Vec<char> = name.chars().collect();
    let mut out = String::with_capacity(name.len() + 4);
    for (i, &c) in chars.iter().enumerate() {
        if c.is_uppercase() {
            let previous = i.checked_sub(1).map(|p| chars[p]);
            let next = chars.get(i + 1);
            let boundary = previous.is_some_and(|p| p.is_lowercase() || p.is_ascii_digit())
                || (previous.is_some_and(char::is_uppercase)
                    && next.is_some_and(|n| n.is_lowercase()));
            if boundary && !out.ends_with('_') {
                out.push('_');
            }
            out.extend(c.to_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

fn is_identifier(text: &str) -> bool {
    let mut chars = text.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

struct SchemaName {
    full: String,
    package: String,
    short: String,
    file: String,
}

fn schema_name(input: &DeriveInput, allowed: &[&str]) -> syn::Result<(SchemaName, SchemaAttr)> {
    let attr = schema_attr(&input.attrs, allowed)?;
    let Some(name) = &attr.name else {
        return Err(Error::new(
            input.ident.span(),
            "#[derive(Schema)] needs #[schema(name = \"package.v1.Name\")]",
        ));
    };
    let full = name.value();
    let Some((package, short)) = full.rsplit_once('.') else {
        return Err(Error::new(
            name.span(),
            "the schema name needs a package: \"package.v1.Name\"",
        ));
    };
    if !full.split('.').all(is_identifier) {
        return Err(Error::new(
            name.span(),
            "each dotted part of the schema name must be an identifier",
        ));
    }
    let file = format!("{}/{}.proto", package.replace('.', "/"), snake_case(short));
    Ok((
        SchemaName {
            package: package.to_owned(),
            short: short.to_owned(),
            file,
            full,
        },
        attr,
    ))
}

// ── Expansion ──────────────────────────────────────────────────────────────────────────────

fn expand(input: &DeriveInput) -> syn::Result<Tokens> {
    if !input.generics.params.is_empty() {
        return Err(Error::new(
            input.generics.span(),
            "generic types are not supported: a schema names one concrete message",
        ));
    }
    match &input.data {
        Data::Struct(data) => {
            let (name, _) = schema_name(input, &["name"])?;
            if matches!(data.fields, Fields::Unit) {
                return Err(Error::new(
                    input.ident.span(),
                    "a unit struct has no fields to tag: write `struct Name {}` for an empty message",
                ));
            }
            let fields = named_fields(&data.fields, &input.ident.to_string())?;
            Ok(expand_struct(input, &name, &fields))
        }
        Data::Enum(data) => {
            if data.variants.is_empty() {
                return Err(Error::new(
                    input.ident.span(),
                    "an enum with no variants has no schema",
                ));
            }
            if data
                .variants
                .iter()
                .all(|v| matches!(v.fields, Fields::Unit))
            {
                let (name, _) = schema_name(input, &["name"])?;
                expand_unit_enum(input, &name, data)
            } else {
                let (name, attr) = schema_name(input, &["name", "oneof"])?;
                expand_data_enum(input, &name, attr.oneof, data)
            }
        }
        Data::Union(_) => Err(Error::new(
            input.ident.span(),
            "unions have no protobuf form",
        )),
    }
}

fn docs_tokens(docs: &[String]) -> Tokens {
    quote!(&[#(#docs),*])
}

fn cardinality_tokens(cardinality: Cardinality) -> Tokens {
    match cardinality {
        Cardinality::Singular => quote!(__p::Cardinality::Singular),
        Cardinality::Optional => quote!(__p::Cardinality::Optional),
        Cardinality::Repeated => quote!(__p::Cardinality::Repeated),
    }
}

fn field_infos(fields: &[FieldSpec]) -> Tokens {
    let infos = fields.iter().map(|f| {
        let name = &f.proto_name;
        let tag = f.tag;
        let docs = docs_tokens(&f.docs);
        let cardinality = cardinality_tokens(f.cardinality);
        let element = f.element.rust_type();
        quote! {
            __p::FieldInfo {
                name: #name,
                number: #tag,
                docs: #docs,
                cardinality: #cardinality,
                kind: <#element as __p::ProtoValue>::KIND,
            }
        }
    });
    quote!(&[#(#infos),*])
}

/// Statements writing `fields` to `out`, in ascending tag order; `access` gives a reference
/// to each field's value.
fn encode_fields(fields: &[FieldSpec], access: impl Fn(&FieldSpec) -> Tokens) -> Tokens {
    let mut ordered: Vec<&FieldSpec> = fields.iter().collect();
    ordered.sort_by_key(|f| f.tag);
    let statements = ordered.into_iter().map(|f| {
        let tag = f.tag;
        let element = f.element.rust_type();
        let value = access(f);
        match f.cardinality {
            Cardinality::Singular => quote!(__p::encode_singular::<#element>(#tag, #value, out);),
            Cardinality::Optional => quote!(__p::encode_optional::<#element>(#tag, #value, out);),
            Cardinality::Repeated => quote!(__p::encode_repeated::<#element>(#tag, #value, out);),
        }
    });
    quote!(#(#statements)*)
}

/// An expression reading `fields` from `bytes` (at `depth`) and building `constructor { .. }`;
/// it uses `?`, so it sits in a function returning `Result<_, DecodeError>`.
fn decode_fields(fields: &[FieldSpec], message: &str, constructor: Tokens) -> Tokens {
    let slots: Vec<Ident> = (0..fields.len())
        .map(|i| format_ident!("__field_{}", i))
        .collect();
    let declarations = fields.iter().zip(&slots).map(|(f, slot)| {
        let element = f.element.rust_type();
        match f.cardinality {
            Cardinality::Repeated => {
                quote!(let mut #slot: ::std::vec::Vec<#element> = ::std::vec::Vec::new();)
            }
            Cardinality::Singular | Cardinality::Optional => {
                quote!(let mut #slot: ::core::option::Option<#element> = ::core::option::Option::None;)
            }
        }
    });
    let arms = fields.iter().zip(&slots).map(|(f, slot)| {
        let tag = f.tag;
        let at = quote!(__p::FieldAt { message: #message, field_number: #tag });
        match f.cardinality {
            Cardinality::Repeated => {
                quote!(#tag => __p::decode_repeated(&mut #slot, wire_type, &mut reader, #at, depth)?,)
            }
            Cardinality::Singular | Cardinality::Optional => {
                quote!(#tag => __p::decode_singular(&mut #slot, wire_type, &mut reader, #at, depth)?,)
            }
        }
    });
    let inits = fields.iter().zip(&slots).map(|(f, slot)| {
        let ident = &f.ident;
        match f.cardinality {
            Cardinality::Singular => quote!(#ident: __p::finish_singular(#slot, depth)?,),
            Cardinality::Optional | Cardinality::Repeated => quote!(#ident: #slot,),
        }
    });
    quote! {{
        #(#declarations)*
        let mut reader = __p::Reader::new(bytes);
        while let ::core::option::Option::Some((field_number, wire_type)) = reader.next_tag()? {
            match field_number {
                #(#arms)*
                _ => reader.skip(wire_type)?,
            }
        }
        #constructor { #(#inits)* }
    }}
}

/// Path builder methods for `fields`, on a builder whose path is `self.0`.
fn path_methods(fields: &[FieldSpec], vis: &Visibility) -> Tokens {
    let methods = fields.iter().map(|f| {
        let ident = &f.ident;
        let at = format_ident!("{}_at", ident.unraw());
        let tag = f.tag;
        let element = f.element.rust_type();
        let to_element = |index: Tokens| match &f.element {
            Element::Scalar(_) | Element::Bytes => (
                quote!(__p::Path<R, #element>),
                quote!(self.0.then::<#element>(#tag, #index)),
            ),
            Element::Derived(ty) => (
                quote!(<#ty as __p::HasPaths>::Paths<R>),
                quote!(<#ty>::__protoarc_paths_at(self.0.then::<#ty>(#tag, #index))),
            ),
        };
        match f.cardinality {
            Cardinality::Singular | Cardinality::Optional => {
                let (ret, body) = to_element(quote!(::core::option::Option::None));
                quote!(#vis const fn #ident(self) -> #ret { #body })
            }
            Cardinality::Repeated => {
                let (ret, body) = to_element(quote!(::core::option::Option::Some(index)));
                quote! {
                    #vis const fn #ident(self) -> __p::Path<R, ::std::vec::Vec<#element>> {
                        self.0.then::<::std::vec::Vec<#element>>(#tag, ::core::option::Option::None)
                    }
                    #vis const fn #at(self, index: usize) -> #ret { #body }
                }
            }
        }
    });
    quote!(#(#methods)*)
}

/// A builder struct over `Path<R, leaf>` with `path()` and `methods`.
fn builder(builder_ident: &Ident, leaf: Tokens, vis: &Visibility, methods: Tokens) -> Tokens {
    quote! {
        #[doc(hidden)]
        #[allow(non_camel_case_types)]
        #vis struct #builder_ident<R>(__p::Path<R, #leaf>);
        impl<R> ::core::clone::Clone for #builder_ident<R> {
            fn clone(&self) -> Self { *self }
        }
        impl<R> ::core::marker::Copy for #builder_ident<R> {}
        impl<R> #builder_ident<R> {
            /// The path to this value itself.
            #vis const fn path(self) -> __p::Path<R, #leaf> { self.0 }
            #methods
        }
    }
}

/// What every derived type gets: `Described`, `HasPaths`, and the hidden builder hook.
fn common(input: &DeriveInput, info: Tokens, builder_ident: &Ident) -> Tokens {
    let ident = &input.ident;
    let vis = &input.vis;
    quote! {
        impl __p::Described for #ident {
            const TYPE: &'static __p::TypeInfo = &#info;
        }
        impl __p::HasPaths for #ident {
            type Paths<R> = #builder_ident<R>;
        }
        impl #ident {
            #[doc(hidden)]
            #vis const fn __protoarc_paths_at<R>(prefix: __p::Path<R, Self>) -> #builder_ident<R> {
                #builder_ident(prefix)
            }
        }
    }
}

fn wrap(body: Tokens) -> Tokens {
    quote! {
        // A variant with no fields leaves the generated reader and depth unused.
        #[allow(unused_variables, unused_mut)]
        const _: () = {
            use ::protoarc_schema::__private as __p;
            #body
        };
    }
}

fn type_info(name: &SchemaName, docs: &[String], shape: Tokens) -> Tokens {
    let SchemaName {
        full,
        package,
        file,
        ..
    } = name;
    let docs = docs_tokens(docs);
    quote! {
        __p::TypeInfo {
            full_name: #full,
            package: #package,
            file: #file,
            docs: #docs,
            shape: #shape,
        }
    }
}

/// The `ProtoValue` impl every derived message shares.
fn message_value(ident: &Ident, vis: &Visibility) -> Tokens {
    quote! {
        impl __p::ProtoValue for #ident {
            const KIND: __p::ValueKind = __p::ValueKind::Message(__p::type_info_of::<#ident>);
            const WIRE_TYPE: __p::WireType = __p::WireType::Len;
            const ALWAYS_WRITTEN: bool = true;

            fn is_default(&self) -> bool { false }
            fn put_payload(&self, out: &mut ::std::vec::Vec<u8>) {
                let mut body = ::std::vec::Vec::new();
                <Self as __p::Schema>::encode_body(self, &mut body);
                __p::put_len_delimited(&body, out);
            }
            fn read_payload(
                reader: &mut __p::Reader<'_>,
                _at: __p::FieldAt,
                depth: usize,
            ) -> ::core::result::Result<Self, __p::DecodeError> {
                let bytes = reader.read_len_delimited()?;
                <Self as __p::Schema>::decode_body(bytes, __p::deeper(depth)?)
            }
            fn absent(depth: usize) -> ::core::result::Result<Self, __p::DecodeError> {
                <Self as __p::Schema>::decode_body(&[], __p::deeper(depth)?)
            }
        }
        impl #ident {
            /// The path builder rooted at this message: `paths().field()...`.
            #vis const fn paths() -> <Self as __p::HasPaths>::Paths<Self> {
                Self::__protoarc_paths_at(__p::Path::root())
            }
        }
    }
}

fn expand_struct(input: &DeriveInput, name: &SchemaName, fields: &[FieldSpec]) -> Tokens {
    let ident = &input.ident;
    let vis = &input.vis;
    let full = &name.full;
    let builder_ident = format_ident!("__{}Paths", ident);
    let field_infos = field_infos(fields);
    let info = type_info(
        name,
        &docs(&input.attrs),
        quote!(__p::Shape::Message { fields: #field_infos, oneof: ::core::option::Option::None, nested: &[] }),
    );
    let encode = encode_fields(fields, |f| {
        let field = &f.ident;
        quote!(&self.#field)
    });
    let decode = decode_fields(fields, full, quote!(Self));
    let common = common(input, info, &builder_ident);
    let value = message_value(ident, vis);
    let builder = builder(
        &builder_ident,
        quote!(#ident),
        vis,
        path_methods(fields, vis),
    );
    wrap(quote! {
        #common
        #value
        impl __p::Schema for #ident {
            fn encode_body(&self, out: &mut ::std::vec::Vec<u8>) { #encode }
            fn decode_body(bytes: &[u8], depth: usize) -> ::core::result::Result<Self, __p::DecodeError> {
                ::core::result::Result::Ok(#decode)
            }
        }
        #builder
    })
}

fn expand_unit_enum(
    input: &DeriveInput,
    name: &SchemaName,
    data: &syn::DataEnum,
) -> syn::Result<Tokens> {
    let ident = &input.ident;
    let vis = &input.vis;
    let full = &name.full;
    let prefix = snake_case(&name.short).to_uppercase();
    let mut values: Vec<(Ident, String, i32, Vec<String>)> = Vec::new();
    for variant in &data.variants {
        let attr = schema_attr(&variant.attrs, &["tag", "name"])?;
        let Some(tag) = attr.tag else {
            return Err(Error::new(
                variant.ident.span(),
                format!("variant `{}` needs #[schema(tag = N)]", variant.ident),
            ));
        };
        let number: i32 = tag.base10_parse()?;
        if let Some(other) = values.iter().find(|v| v.2 == number) {
            return Err(Error::new(
                tag.span(),
                format!("tag {number} is already used by variant `{}`", other.0),
            ));
        }
        let value_name = match attr.name {
            Some(name) => name.value(),
            None => format!(
                "{prefix}_{}",
                snake_case(&variant.ident.to_string()).to_uppercase()
            ),
        };
        values.push((
            variant.ident.clone(),
            value_name,
            number,
            docs(&variant.attrs),
        ));
    }
    let Some(zero) = values.iter().find(|v| v.2 == 0).map(|v| v.0.clone()) else {
        return Err(Error::new(
            input.ident.span(),
            "an open enum needs a variant with #[schema(tag = 0)]: it is the value of an unset field",
        ));
    };
    let value_infos = values.iter().map(|(_, value_name, number, docs)| {
        let docs = docs_tokens(docs);
        quote!(__p::EnumValueInfo { name: #value_name, number: #number, docs: #docs })
    });
    let to_number = values.iter().map(|(v, _, n, _)| quote!(Self::#v => #n,));
    let from_number = values
        .iter()
        .map(|(v, _, n, _)| quote!(#n => ::core::option::Option::Some(Self::#v),));
    let info = type_info(
        name,
        &docs(&input.attrs),
        quote!(__p::Shape::Enum { values: &[#(#value_infos),*] }),
    );
    let builder_ident = format_ident!("__{}Paths", ident);
    let common = common(input, info, &builder_ident);
    let builder = builder(&builder_ident, quote!(#ident), vis, quote!());
    Ok(wrap(quote! {
        #common
        impl __p::SchemaEnum for #ident {
            fn number(&self) -> i32 { match self { #(#to_number)* } }
            fn from_number(number: i32) -> ::core::option::Option<Self> {
                match number { #(#from_number)* _ => ::core::option::Option::None }
            }
        }
        impl __p::ProtoValue for #ident {
            const KIND: __p::ValueKind = __p::ValueKind::Enum(__p::type_info_of::<#ident>);
            const WIRE_TYPE: __p::WireType = __p::WireType::Varint;
            const ALWAYS_WRITTEN: bool = false;

            fn is_default(&self) -> bool { __p::SchemaEnum::number(self) == 0 }
            fn put_payload(&self, out: &mut ::std::vec::Vec<u8>) {
                // An enum is an int32 on the wire: a negative number takes 10 bytes.
                __p::put_varint(i64::from(__p::SchemaEnum::number(self)) as u64, out);
            }
            fn read_payload(
                reader: &mut __p::Reader<'_>,
                at: __p::FieldAt,
                _depth: usize,
            ) -> ::core::result::Result<Self, __p::DecodeError> {
                let number = reader.read_varint()? as i32;
                <Self as __p::SchemaEnum>::from_number(number).ok_or(__p::DecodeError::UnknownEnumNumber {
                    at,
                    enum_name: #full,
                    number,
                })
            }
            fn absent(_depth: usize) -> ::core::result::Result<Self, __p::DecodeError> {
                ::core::result::Result::Ok(Self::#zero)
            }
        }
        #builder
    }))
}

struct VariantSpec {
    ident: Ident,
    field_name: String,
    tag: u32,
    fields: Vec<FieldSpec>,
    docs: Vec<String>,
}

fn expand_data_enum(
    input: &DeriveInput,
    name: &SchemaName,
    oneof: Option<LitStr>,
    data: &syn::DataEnum,
) -> syn::Result<Tokens> {
    let ident = &input.ident;
    let vis = &input.vis;
    let full = &name.full;
    let oneof_name = match oneof {
        Some(lit) if is_identifier(&lit.value()) => lit.value(),
        Some(lit) => {
            return Err(Error::new(
                lit.span(),
                "the oneof name must be an identifier",
            ));
        }
        None => "kind".to_owned(),
    };
    let mut variants: Vec<VariantSpec> = Vec::new();
    for variant in &data.variants {
        let tag = field_tag(
            &variant.attrs,
            variant.ident.span(),
            &format!("variant `{}`", variant.ident),
        )?;
        if let Some(other) = variants.iter().find(|v| v.tag == tag) {
            return Err(Error::new(
                variant.ident.span(),
                format!("tag {tag} is already used by variant `{}`", other.ident),
            ));
        }
        if matches!(variant.fields, Fields::Unnamed(_)) {
            return Err(Error::new(
                variant.fields.span(),
                "tuple variants are not supported: name the variant's fields, `Variant { field: T }`, each with #[schema(tag = N)]",
            ));
        }
        variants.push(VariantSpec {
            ident: variant.ident.clone(),
            field_name: snake_case(&variant.ident.to_string()),
            tag,
            fields: named_fields(&variant.fields, &variant.ident.to_string())?,
            docs: docs(&variant.attrs),
        });
    }

    let variant_info_fns: Vec<Ident> = variants
        .iter()
        .map(|v| format_ident!("__protoarc_variant_{}", v.field_name))
        .collect();
    let variant_infos = variants.iter().zip(&variant_info_fns).map(|(v, f)| {
        let variant_name = SchemaName {
            full: format!("{full}.{}", v.ident),
            package: name.package.clone(),
            short: v.ident.to_string(),
            file: name.file.clone(),
        };
        let fields = field_infos(&v.fields);
        let info = type_info(
            &variant_name,
            &v.docs,
            quote!(__p::Shape::Message { fields: #fields, oneof: ::core::option::Option::None, nested: &[] }),
        );
        quote! {
            #[doc(hidden)]
            fn #f() -> &'static __p::TypeInfo {
                static INFO: __p::TypeInfo = #info;
                &INFO
            }
        }
    });
    let member_infos = variants.iter().zip(&variant_info_fns).map(|(v, f)| {
        let field_name = &v.field_name;
        let tag = v.tag;
        quote! {
            __p::FieldInfo {
                name: #field_name,
                number: #tag,
                docs: &[],
                cardinality: __p::Cardinality::OneofMember,
                kind: __p::ValueKind::Message(#ident::#f),
            }
        }
    });
    let info = type_info(
        name,
        &docs(&input.attrs),
        quote!(__p::Shape::Message {
            fields: &[#(#member_infos),*],
            oneof: ::core::option::Option::Some(#oneof_name),
            nested: &[#(#ident::#variant_info_fns),*],
        }),
    );

    let encode_arms = variants.iter().map(|v| {
        let variant = &v.ident;
        let tag = v.tag;
        let bindings = v.fields.iter().map(|f| &f.ident);
        let body = encode_fields(&v.fields, |f| {
            let field = &f.ident;
            quote!(#field)
        });
        quote! {
            Self::#variant { #(#bindings),* } => {
                __p::put_tag(#tag, __p::WireType::Len, out);
                let mut body = ::std::vec::Vec::new();
                {
                    let out = &mut body;
                    #body
                }
                __p::put_len_delimited(&body, out);
            }
        }
    });
    let decode_arms = variants.iter().map(|v| {
        let variant = &v.ident;
        let tag = v.tag;
        let message = format!("{full}.{variant}");
        let decode = decode_fields(&v.fields, &message, quote!(Self::#variant));
        quote! {
            #tag => {
                let at = __p::FieldAt { message: #full, field_number: #tag };
                // A variant is a message field: given twice it is refused, as a singular
                // message field is (decode_singular), not merged.
                if ::core::matches!(found, ::core::option::Option::Some(Self::#variant { .. })) {
                    return ::core::result::Result::Err(__p::DecodeError::DuplicateMessageField { at });
                }
                let bytes = __p::read_variant(wire_type, &mut outer, at)?;
                let depth = __p::deeper(depth)?;
                found = ::core::option::Option::Some(#decode);
            }
        }
    });

    let builder_ident = format_ident!("__{}Paths", ident);
    let variant_builders = variants.iter().map(|v| {
        let variant_builder = format_ident!("__{}{}Paths", ident, v.ident);
        let tag = v.tag;
        let leaf = quote!(__p::Variant<#ident, #tag>);
        builder(&variant_builder, leaf, vis, path_methods(&v.fields, vis))
    });
    let variant_methods = variants.iter().map(|v| {
        let variant_builder = format_ident!("__{}{}Paths", ident, v.ident);
        let method = format_ident!("{}", v.field_name);
        let tag = v.tag;
        quote! {
            #vis const fn #method(self) -> #variant_builder<R> {
                #variant_builder(self.0.then::<__p::Variant<#ident, #tag>>(#tag, ::core::option::Option::None))
            }
        }
    });
    let common = common(input, info, &builder_ident);
    let value = message_value(ident, vis);
    let builder = builder(
        &builder_ident,
        quote!(#ident),
        vis,
        quote!(#(#variant_methods)*),
    );
    Ok(wrap(quote! {
        impl #ident { #(#variant_infos)* }
        #common
        #value
        impl __p::Schema for #ident {
            fn encode_body(&self, out: &mut ::std::vec::Vec<u8>) {
                match self { #(#encode_arms)* }
            }
            fn decode_body(bytes: &[u8], depth: usize) -> ::core::result::Result<Self, __p::DecodeError> {
                let mut found: ::core::option::Option<Self> = ::core::option::Option::None;
                let mut outer = __p::Reader::new(bytes);
                while let ::core::option::Option::Some((field_number, wire_type)) = outer.next_tag()? {
                    match field_number {
                        #(#decode_arms)*
                        _ => outer.skip(wire_type)?,
                    }
                }
                found.ok_or(__p::DecodeError::NoVariant { message: #full })
            }
        }
        #builder
        #(#variant_builders)*
    }))
}
