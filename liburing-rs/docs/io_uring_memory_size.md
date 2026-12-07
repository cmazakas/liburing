Return the memory size needed for a ring

# DESCRIPTION

The [io_uring_memory_size] function returns the amount of memory,
in bytes, needed for the rings of an io_uring set up with *entries* SQ
entries and the setup flags given in *flags*. This covers the SQ and CQ
rings, the SQ index array, and the array of SQEs, each rounded up to the
page size.

As when setting up a ring, *entries* is rounded up to the next power of
two, and the CQ ring is twice the size of the SQ ring. The flags that
change the layout of the rings, such as **IORING_SETUP_SQE128**,
**IORING_SETUP_CQE32** and **IORING_SETUP_NO_SQARRAY**, are taken into
account. To specify the size of the CQ ring, use
[io_uring_memory_size_params] instead.

This is useful for applications that provide the memory for the rings
themselves, see [io_uring_queue_init_mem], or that want to know the
memory footprint of a ring before setting it up.

# RETURN VALUE

Returns the needed memory size in bytes on success. On failure, a
negative errno value is returned:

**-EINVAL**\
*entries* is 0, or is larger than the kernel maximum and
**IORING_SETUP_CLAMP** is not set in *flags*, or **IORING_SETUP_CQSIZE**
is set in *flags*.

# SEE ALSO

[io_uring_memory_size_params], [io_uring_mlock_size],
[io_uring_queue_init], [io_uring_queue_init_mem]
