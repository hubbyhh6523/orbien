use orbien_core::msg::{read_msg, write_msg, Message, MessageReadError};
use serde_json::Value;

#[tokio::test]
async fn shared_control_frames() {
    let cases: Vec<Value> =
        serde_json::from_str(include_str!("../../tests/protocol/control-frames.json")).unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let ty = case["type"].as_str().unwrap().as_bytes();
        assert_eq!(ty.len(), 1);
        let body = serde_json::to_vec(&case["body"]).unwrap();
        let mut frame = vec![ty[0]];
        frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
        frame.extend_from_slice(&body);
        let mut input = frame.as_slice();
        let decoded = read_msg(&mut input).await;
        if case["rust_reject"] == true {
            assert!(matches!(decoded, Err(MessageReadError::Json(_))), "{case}");
            assert!(input.is_empty());
            continue;
        }
        let message = decoded.unwrap();
        assert!(input.is_empty());
        let name = match &message {
            Message::Login(_) => "Login",
            Message::NewTunnel(_) => "NewTunnel",
            Message::Ping(_) => "Ping",
            Message::Pong(_) => "Pong",
            Message::NewTunnelResp(_) => "NewTunnelResp",
            Message::KickOut(_) => "KickOut",
            _ => panic!("unexpected message for {case}"),
        };
        assert_eq!(case["message"], name);
        let mut encoded = Vec::new();
        write_msg(&mut encoded, &message).await.unwrap();
        assert_eq!(encoded[0], ty[0]);
        assert_eq!(&encoded[1..5], &((encoded.len() - 5) as u32).to_le_bytes());
        let mut expected = case
            .get("rust_expected")
            .unwrap_or(&case["expected"])
            .clone();
        if let Some(extra) = case.get("rust_extra") {
            for (key, value) in extra.as_object().unwrap() {
                assert!(expected.get(key).is_none(), "duplicate key: {key}");
                expected[key] = value.clone();
            }
        }
        assert_eq!(
            serde_json::from_slice::<Value>(&encoded[5..]).unwrap(),
            expected,
            "{case}"
        );
    }
}
