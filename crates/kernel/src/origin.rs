//! Where the request being answered came from, for the events it causes.
//!
//! The server knows the address a request came from; the contexts that
//! make events while answering it do not, and should not have to pass it
//! along. The request's middleware runs the rest of the request inside
//! [`with_address`], and [`crate::EventMetadata::new`] reads
//! [`current_address`]. See `docs/architecture/contexts/audit.md`, "The
//! client and the address", and Decision 0112.
//!
//! The address is set while the wrapped future is polled, and only then,
//! so it follows the request's own task: a task the request spawns does
//! not inherit it. Written with the standard library alone, since the
//! kernel takes no runtime.

use std::cell::Cell;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

thread_local! {
    static ADDRESS: Cell<Option<IpAddr>> = const { Cell::new(None) };
}

/// The address of the request whose future is being polled on this
/// thread, if any.
#[must_use]
pub fn current_address() -> Option<IpAddr> {
    ADDRESS.with(Cell::get)
}

/// Runs `future` with `address` as the address of the request it answers.
pub fn with_address<F: Future>(address: Option<IpAddr>, future: F) -> WithAddress<F> {
    WithAddress {
        address,
        inner: Box::pin(future),
    }
}

/// A future polled with the address of its request in scope. Made by
/// [`with_address`].
pub struct WithAddress<F> {
    address: Option<IpAddr>,
    inner: Pin<Box<F>>,
}

impl<F> std::fmt::Debug for WithAddress<F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WithAddress")
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

/// Puts back the address that was in scope before, even if polling panics.
struct Restore(Option<IpAddr>);

impl Drop for Restore {
    fn drop(&mut self) {
        ADDRESS.with(|cell| cell.set(self.0));
    }
}

impl<F: Future> Future for WithAddress<F> {
    type Output = F::Output;

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Self::Output> {
        let address = self.address;
        let _restore = Restore(ADDRESS.with(|cell| cell.replace(address)));
        self.inner.as_mut().poll(context)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[tokio::test]
    async fn the_address_is_in_scope_only_inside_the_wrapped_future() {
        let address = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        assert_eq!(current_address(), None);
        let seen = with_address(Some(address), async {
            let before = current_address();
            tokio::task::yield_now().await;
            (before, current_address())
        })
        .await;
        assert_eq!(seen, (Some(address), Some(address)));
        assert_eq!(current_address(), None);
    }

    #[tokio::test]
    async fn an_inner_scope_wins_and_the_outer_one_comes_back() {
        let outer = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let inner = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
        let seen = with_address(Some(outer), async {
            let nested = with_address(Some(inner), async { current_address() }).await;
            let none = with_address(None, async { current_address() }).await;
            (nested, none, current_address())
        })
        .await;
        assert_eq!(seen, (Some(inner), None, Some(outer)));
    }

    #[tokio::test]
    async fn two_requests_on_one_thread_keep_their_own_addresses() {
        let one = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        let two = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
        let first = with_address(Some(one), async {
            tokio::task::yield_now().await;
            current_address()
        });
        let second = with_address(Some(two), async {
            tokio::task::yield_now().await;
            current_address()
        });
        let (first, second) = tokio::join!(first, second);
        assert_eq!((first, second), (Some(one), Some(two)));
    }
}
