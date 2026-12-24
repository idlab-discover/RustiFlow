use anyhow::{Context, Result};
use std::time::Duration;

pub(super) trait Port {
    fn check(&self) -> Result<()>;
    fn attach(&mut self) -> Result<()>;
    fn detach(&mut self) -> Result<()>;
}

pub(super) struct Steering<'a, P: Port> {
    ports: &'a mut [P],
    attempted: usize,
}

impl<'a, P: Port> Steering<'a, P> {
    pub(super) async fn arm(
        ports: &'a mut [P],
        exit: &mut (impl std::future::Future<Output = Result<()>> + Unpin),
    ) -> Result<Self> {
        super::check_startup(exit, tokio::task::yield_now()).await?;
        let active = Self::start(ports)?;
        super::check_startup(exit, tokio::task::yield_now()).await?;
        Ok(active)
    }

    fn start(ports: &'a mut [P]) -> Result<Self> {
        Self::validate(ports)?;
        let mut group = Self {
            ports,
            attempted: 0,
        };
        for (index, port) in group.ports.iter_mut().enumerate() {
            group.attempted += 1;
            port.attach()
                .with_context(|| format!("attaching input {index}"))?;
        }
        Self::validate(group.ports)?;
        Ok(group)
    }

    fn validate(ports: &[P]) -> Result<()> {
        for (index, port) in ports.iter().enumerate() {
            port.check()
                .with_context(|| format!("checking input {index}"))?;
        }
        Ok(())
    }

    pub(super) async fn monitor(&self) -> Result<()> {
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            Self::validate(self.ports)?;
        }
    }

    pub(super) fn stop(&mut self) -> Result<()> {
        let mut result = Ok(());
        while self.attempted > 0 {
            self.attempted -= 1;
            let index = self.attempted;
            if let Err(error) = self.ports[index].detach() {
                let error = error.context(format!("detaching input {index}"));
                log::error!("{error:#}");
                if result.is_ok() {
                    result = Err(error);
                }
            }
        }
        result
    }
}

impl<P: Port> Drop for Steering<'_, P> {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    #[derive(Clone, Copy, PartialEq)]
    enum Failure {
        None,
        Check,
        Attach,
        Detach,
    }

    struct Fake<'a> {
        id: i8,
        fail: Cell<Failure>,
        events: &'a RefCell<Vec<i8>>,
    }

    impl Port for Fake<'_> {
        fn check(&self) -> Result<()> {
            anyhow::ensure!(self.fail.get() != Failure::Check, "down");
            Ok(())
        }

        fn attach(&mut self) -> Result<()> {
            self.events.borrow_mut().push(self.id);
            anyhow::ensure!(self.fail.get() != Failure::Attach, "attach");
            Ok(())
        }

        fn detach(&mut self) -> Result<()> {
            self.events.borrow_mut().push(-self.id);
            anyhow::ensure!(self.fail.get() != Failure::Detach, "detach");
            Ok(())
        }
    }

    fn ports(events: &RefCell<Vec<i8>>) -> [Fake<'_>; 3] {
        std::array::from_fn(|i| Fake {
            id: (i + 1) as i8,
            fail: Cell::new(Failure::None),
            events,
        })
    }

    #[tokio::test]
    async fn cancellation_before_or_during_attachment_precludes_readiness() {
        let events = RefCell::default();
        let mut ports = ports(&events);
        let mut stop = std::future::ready(Ok(()));
        assert!(Steering::arm(&mut ports, &mut stop).await.is_err());
        assert!(events.borrow().is_empty());
        let mut stop = std::future::poll_fn(|_| {
            if events.borrow().is_empty() {
                std::task::Poll::Pending
            } else {
                std::task::Poll::Ready(Ok(()))
            }
        });
        assert!(Steering::arm(&mut ports, &mut stop).await.is_err());
        assert_eq!(*events.borrow(), [1, 2, 3, -3, -2, -1]);
    }

    #[test]
    fn preflight_and_attach_failures_leave_no_rules() {
        let events = RefCell::default();
        let mut ports = ports(&events);
        ports[2].fail.set(Failure::Check);
        assert!(Steering::start(&mut ports).is_err());
        assert!(events.borrow().is_empty());
        ports[2].fail.set(Failure::None);
        ports[1].fail.set(Failure::Attach);
        assert!(Steering::start(&mut ports).is_err());
        assert_eq!(events.into_inner(), [1, 2, -2, -1]);
    }

    #[test]
    fn one_failed_detach_never_strands_another_member_or_repeats_cleanup() {
        let events = RefCell::default();
        let mut ports = ports(&events);
        ports[1].fail.set(Failure::Detach);
        let mut group = Steering::start(&mut ports).unwrap();
        assert!(group.stop().is_err());
        drop(group);
        assert_eq!(events.into_inner(), [1, 2, 3, -3, -2, -1]);
    }

    #[test]
    fn a_changed_member_invalidates_the_group() {
        let events = RefCell::default();
        let mut ports = ports(&events);
        let group = Steering::start(&mut ports).unwrap();
        group.ports[0].fail.set(Failure::Check);
        assert!(Steering::validate(group.ports).is_err());
        drop(group);
        assert_eq!(events.into_inner(), [1, 2, 3, -3, -2, -1]);
    }
}
