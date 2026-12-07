Return the kernel head of a provided buffer
ring

# DESCRIPTION

The [io_uring_buf_ring_head] function queries the kernel for the
current head of the provided buffer ring identified by the buffer group
ID *buf_group* in the io_uring *ring*, and stores it in *head*.

The application owns the tail of a provided buffer ring and advances it
when adding buffers. The kernel owns the head and advances it as buffers
are consumed, but the head is not part of the memory shared with the
application, hence the need to ask the kernel for it. The buffers
between the head and the tail are the ones that the kernel has not
consumed yet, see also [io_uring_buf_ring_available].

Available since kernel 6.8.

# NOTES

The returned head reflects the state of the buffer ring at the time that
it was queried. If inflight IO exists that may consume provided buffers
from this buffer group, then the returned value is inherently racy.

# RETURN VALUE

Returns 0 on success, with *head* filled in. On failure, *head* is not
modified and a negative errno value is returned:

**-ENOENT**\
The buffer group *buf_group* does not exist.

**-EINVAL**\
The buffer group was not registered as a provided buffer ring, or the
kernel does not support this operation.

**-EFAULT**\
The kernel could not copy the status to or from the application.

# SEE ALSO

[io_uring_register_buf_ring], [io_uring_setup_buf_ring],
[io_uring_buf_ring_available], [io_uring_buf_ring_advance],
[io_uring_register]
