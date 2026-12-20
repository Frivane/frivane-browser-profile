use super::*;

/// Starts of the cycle seen in the captures (index into the
/// `rotate_among` list). How the stack picks among them is not captured
/// (`quic_tp_rotation_distribution` in `not_captured`), so nothing else is
/// allowed. The profile stores these starts in interface v1.1a.
pub const OBSERVED_ROTATION_STARTS: [usize; 3] = [0, 4, 5];
/// The private parameter Apple writes last.
pub const APPLE_PRIVATE_TAIL: (u64, u8) = (0xff08_0808, 0x07);
/// Parameter IDs that may rotate, with their value in the plan.
const ROTATING: [u64; 7] = [0x04, 0x05, 0x06, 0x07, 0x09, 0x0e, 0x0f];

pub(crate) fn validate(t: &QuicTransportPlan, i: &QuicInitialPlan) -> Result<(), ProfileError> {
    require(t.apply, "Apple transport parameters must be applied")?;
    let TpOrder::RotateAmong { ids, starts } = &t.order else {
        return Err(fail("Apple rotates the parameter cycle"));
    };
    require(
        !ids.is_empty()
            && ids.iter().all(|id| ROTATING.contains(id))
            && ids
                .iter()
                .enumerate()
                .all(|(at, id)| !ids[..at].contains(id)),
        "the cycle lists distinct standard parameters with values",
    )?;
    require(
        starts
            .iter()
            .copied()
            .map(usize::from)
            .eq(OBSERVED_ROTATION_STARTS)
            && starts.iter().all(|s| usize::from(*s) < ids.len()),
        "observed rotation starts index the cycle",
    )?;
    require(
        !ids.contains(&0x0f) || i.scid_len == 0,
        "initial_source_connection_id in the cycle is empty (SCID length 0)",
    )?;
    require(
        matches!(t.initial_max_streams_uni, Param::Value(_))
            && matches!(t.active_connection_id_limit, Param::Value(_)),
        "initial_max_streams_uni and active_connection_id_limit are measured",
    )?;
    validate_absent(t)?;
    require(
        t.extra.is_empty()
            && t.extra_tail.len() == 1
            && t.extra_tail[0].0 == APPLE_PRIVATE_TAIL.0
            && t.extra_tail[0].1 == [APPLE_PRIVATE_TAIL.1],
        "only the private 0xff080808 = 07 parameter, always last",
    )?;
    validate_initial(i)
}

fn validate_absent(t: &QuicTransportPlan) -> Result<(), ProfileError> {
    require(
        matches!(t.max_idle_timeout_ms, Param::Absent)
            && matches!(t.max_udp_payload_size, Param::Absent)
            && matches!(t.initial_max_streams_bidi, Param::Absent)
            && matches!(t.max_ack_delay_ms, Param::Absent)
            && matches!(t.min_ack_delay, Param::Absent)
            && matches!(t.google_initial_rtt, Param::Absent)
            && matches!(t.grease_params, Param::Absent),
        "Apple omits 0x01, 0x03, 0x08, max_ack_delay, min_ack_delay, Google and GREASE",
    )?;
    require(
        !t.grease_quic_bit
            && t.max_datagram_frame_size.is_none()
            && t.version_information.is_none()
            && t.google_connection_options.is_none(),
        "Apple sends no grease_quic_bit, datagram size, version_information or Google options",
    )
}

fn validate_initial(i: &QuicInitialPlan) -> Result<(), ProfileError> {
    require(
        matches!(i.dcid_len, CidLen::Fixed(8)) && i.scid_len == 0,
        "Apple DCID is 8 bytes and SCID empty",
    )?;
    require(
        matches!(i.first_packet_number, PacketNumberStart::Fixed(0)),
        "Apple numbers Initial packets from 0",
    )?;
    require(
        i.datagram_size == 1200,
        "Apple Initial datagrams are 1200 bytes",
    )?;
    require(
        matches!(i.padding, InitialPadding::PaddingFrames)
            && matches!(i.crypto_layout, CryptoLayout::InOrder),
        "CRYPTO in order, PADDING frames inside the packet",
    )
}
