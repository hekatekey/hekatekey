//! ProtocolMapperRepresentations, alone and as the `protocolMappers` of a
//! client or client scope.

use serde_json::{json, Map, Value};

use super::Refusal;
use crate::protocol_mapper::{check_count, ProtocolMapper};

/// The ProtocolMapperRepresentation of `mapper`.
pub fn representation(mapper: &ProtocolMapper) -> Value {
    json!(mapper.effective())
}

/// Two mappers of a client or client scope have one name.
pub fn taken() -> Refusal {
    Refusal::Conflict("Protocol mapper exists with same name".into())
}

/// The mappers of a list of representations, no two of one name.
pub fn parse_all(body: &Value) -> Result<Vec<ProtocolMapper>, Refusal> {
    let items = body
        .as_array()
        .ok_or_else(|| Refusal::invalid("the protocol mappers must be a list"))?;
    check_count(items.len()).map_err(Refusal::invalid)?;
    let mut mappers: Vec<ProtocolMapper> = Vec::new();
    for item in items {
        let mapper = ProtocolMapper::parse(item).map_err(Refusal::invalid)?;
        if mappers
            .iter()
            .any(|m| m.name == mapper.name && m.protocol == mapper.protocol)
        {
            return Err(taken());
        }
        mappers.push(mapper);
    }
    Ok(mappers)
}

/// The `protocolMappers` a client's or client scope's representation gives.
pub fn given(body: &Map<String, Value>) -> Result<Option<Vec<ProtocolMapper>>, Refusal> {
    match body.get("protocolMappers") {
        None | Some(Value::Null) => Ok(None),
        Some(mappers) => parse_all(mappers).map(Some),
    }
}

/// Put `mappers` in a representation, which leaves them out when there are
/// none (`ModelToRepresentation`).
pub fn show(representation: &mut Value, mappers: &[ProtocolMapper]) {
    if let Some(object) = representation.as_object_mut() {
        object.remove("protocolMappers");
        if !mappers.is_empty() {
            let all = mappers.iter().map(self::representation).collect();
            object.insert("protocolMappers".into(), Value::Array(all));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mappers_are_given_shown_and_named_once() {
        let mapper = json!({
            "name": "plan", "protocol": "openid-connect",
            "protocolMapper": "oidc-hardcoded-claim-mapper",
            "config": { "claim.name": "plan", "claim.value": "gold",
                        "access.token.claim": "true" }
        });
        let body = |mappers: Value| Map::from_iter([("protocolMappers".to_string(), mappers)]);
        assert_eq!(given(&Map::new()), Ok(None));
        assert_eq!(given(&body(Value::Null)), Ok(None));
        let one = given(&body(json!([mapper]))).unwrap().unwrap();
        let mut shown = json!({ "name": "s" });
        show(&mut shown, &one);
        assert_eq!(shown["protocolMappers"][0]["name"], "plan");
        let again = parse_all(&shown["protocolMappers"]).unwrap();
        assert_eq!(again[0].effective().config, one[0].effective().config);
        show(&mut shown, &[]);
        assert_eq!(shown, json!({ "name": "s" }));
        assert_eq!(parse_all(&json!([mapper, mapper])), Err(taken()));
        for wrong in [json!({}), json!([{ "name": "x" }])] {
            assert!(matches!(parse_all(&wrong), Err(Refusal::Invalid(_))));
        }
    }
}
