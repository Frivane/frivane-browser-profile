use super::*;

/// `:method :scheme :path :authority` in every captured request.
pub const PSEUDO_ORDER: [PseudoHeader; 4] = [
    PseudoHeader::Method,
    PseudoHeader::Scheme,
    PseudoHeader::Path,
    PseudoHeader::Authority,
];
pub(crate) fn validate(h: &Http2Profile) -> Result<(), ProfileError> {
    let ids: Vec<u16> = h.settings.iter().map(|(id, _)| *id).collect();
    require(
        ids.iter()
            .enumerate()
            .all(|(at, id)| !ids[..at].contains(id)),
        "SETTINGS IDs do not repeat",
    )?;
    require(
        ids.contains(&9),
        "Apple sends SETTINGS_NO_RFC7540_PRIORITIES (9)",
    )?;
    require(
        h.connection_window_increment > 0,
        "connection WINDOW_UPDATE is measured",
    )?;
    require(
        h.stream_window_increment.is_none(),
        "Apple sends no per-stream WINDOW_UPDATE",
    )?;
    require(
        h.pseudo_header_order == PSEUDO_ORDER,
        "pseudo-headers are m, s, p, a",
    )?;
    require(h.first_stream_id == 1, "Apple opens requests on stream 1")?;
    for kind in [RequestKind::Navigation, RequestKind::FetchPost] {
        let Some(shape) = h.requests.iter().find(|r| r.kind == kind) else {
            return Err(fail("navigation and fetch POST shapes are measured"));
        };
        require(
            shape.priority.is_none(),
            "Apple sets no PRIORITY flag; RFC 9218 header instead",
        )?;
        let names = &shape.header_order;
        require(
            names
                .iter()
                .enumerate()
                .all(|(at, n)| !n.starts_with(':') && !names[..at].contains(n)),
            "header order repeats a name or lists a pseudo-header",
        )?;
        require(
            names.iter().any(|n| n == "priority") && names.iter().any(|n| n == "user-agent"),
            "header order carries priority and user-agent",
        )?;
    }
    require(
        h.requests
            .iter()
            .all(|r| matches!(r.kind, RequestKind::Navigation | RequestKind::FetchPost)),
        "only navigation and fetch POST are measured for Safari",
    )
}
