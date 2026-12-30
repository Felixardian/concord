use concord_common::CoreError;

use super::*;

/// Dials through three members: the first is left early, the second fails with `second`, and the first then ends
/// `again`, or is not dialed again without one. No dial goes to the third.
async fn dial(second: io::Error, again: Option<io::Result<DuplexStream>>) -> io::Result<()> {
    let (send, mut pending) = mpsc::unbounded_channel();
    let (tunnel, runtime) = smart_tunnel(Some(send)).await;
    let first = chain(&runtime, &["DIRECT", "three"]);
    let usual = Duration::from_millis(100);
    runtime.outbounds.smart_dial_succeeded(&first, None, usual);
    let live = runtime.live();
    let mut flow = crate::inner::inner_flow(&Address::new("three.org", 443), Network::Tcp, None);
    let dial = crate::tcp::dial_traced(tunnel.inner(), &runtime, &mut flow, &live);
    let (result, _left_early) = tokio::join!(dial, async {
        let left_early = next_dial(&mut pending).await;
        next_dial(&mut pending).await.send(Err(second)).unwrap();
        if let Some(again) = again {
            next_dial(&mut pending).await.send(again).unwrap();
        }
        left_early
    });
    assert!(pending.try_recv().is_err(), "another dial was made");
    let (_, decision, _) = result.map_err(|failed| failed.error)?;
    assert_eq!(decision.chain[..], first[..]);
    Ok(())
}

fn refused() -> io::Error {
    CoreError::TargetRefused("502".into()).into()
}

#[tokio::test(start_paused = true)]
async fn a_dial_goes_back_to_its_first_choice_when_another_member_refuses_the_target() {
    let connected = tokio::io::duplex(64).0;
    dial(refused(), Some(Ok(connected))).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn no_new_member_is_tried_once_one_refused_the_target() {
    let kind = io::ErrorKind::ConnectionRefused;
    let last = dial(refused(), Some(Err(kind.into()))).await.unwrap_err();
    assert_eq!(last.kind(), kind, "the last attempt's error is the dial's");
}

#[tokio::test(start_paused = true)]
async fn a_dial_that_ran_out_of_descriptors_does_not_go_back() {
    let last = dial(CoreError::FdPressure.into(), None).await.unwrap_err();
    assert!(matches!(
        CoreError::find(&last),
        Some(CoreError::FdPressure)
    ));
}
