Mark io_uring completion events as consumed

# DESCRIPTION

The [io_uring_cq_advance] function marks completions belonging to
the *ring* param as consumed, advancing the CQ ring head by *nr*. *nr*
must be the sum of [io_uring_cqe_nr] over the completions being
consumed. For a normal 16-byte CQE that adds one per completion. A
32-byte CQE posted on a ring setup with **IORING_SETUP_CQE_MIXED** adds
two, as it occupies two CQ ring entries.

After the caller has submitted a request with [io_uring_submit],
the application can retrieve the completion with
[io_uring_wait_cqe], [io_uring_peek_cqe], or any of the other
CQE retrieval helpers, and mark it as consumed with
[io_uring_cqe_seen].

The function [io_uring_cqe_seen] calls the function
[io_uring_cq_advance].

Completions must be marked as seen, so their slot can get reused.
Failure to do so will result in the same completion being returned on
the next invocation.

# RETURN VALUE

None

# SEE ALSO

[io_uring_submit], [io_uring_wait_cqe],
[io_uring_peek_cqe], [io_uring_wait_cqes],
[io_uring_wait_cqe_timeout], [io_uring_cqe_seen],
[io_uring_cqe_nr]
