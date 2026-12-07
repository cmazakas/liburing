Iterate pending completion events

# DESCRIPTION

The [io_uring_for_each_cqe] is a macro helper that iterates
completion events belonging to the *ring* using *head* as a temporary
iterator, and points *cqe* to each pending event when iterating.

This helper provides an efficient way to iterate all pending events in
the ring, and then advancing the CQ ring by calling
[io_uring_cq_advance] with the number of CQ ring slots consumed
when done. That is the sum of [io_uring_cqe_nr] over the CQEs seen,
as a 32b CQE on a ring setup with **IORING_SETUP_CQE_MIXED** takes two
slots. As updating the kernel visible CQ ring state involves an ordered
write, doing it once for a number of events is more efficient than
handling each completion separately and calling [io_uring_cqe_seen]
for each of them.

On a ring setup with **IORING_SETUP_CQE_MIXED ,** the kernel may post a
16b pad CQE with **IORING_CQE_F_SKIP** set in order to make a following
32b CQE start at a CQ ring offset that does not wrap around. Such a CQE
does not belong to any request and must not be handled as a completion,
but it does consume a CQ ring slot and hence must still be accounted for
when advancing the ring.

# EXAMPLE

``` c
void handle_cqes(struct io_uring *ring)
{
	struct io_uring_cqe *cqe;
	unsigned head;
	unsigned nr = 0;

	io_uring_for_each_cqe(ring, head, cqe) {
		nr += io_uring_cqe_nr(cqe);
		if (cqe->flags & IORING_CQE_F_SKIP)
			continue;
		/* handle completion */
		printf("cqe: %d\n", cqe->res);
	}

	io_uring_cq_advance(ring, nr);
}
```

# RETURN VALUE

None

# SEE ALSO

[io_uring_wait_cqe_timeout], [io_uring_wait_cqe],
[io_uring_wait_cqes], [io_uring_cqe_seen],
[io_uring_cqe_nr], [io_uring_buf_ring_cq_advance]
