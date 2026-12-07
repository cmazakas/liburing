Register wait regions with io_uring

# DESCRIPTION

The [io_uring_register_wait_reg] function registers wait regions
with the io_uring instance specified by *ring*. The *reg* argument is a
pointer to an array of *struct io_uring_reg_wait* of *nr* entries.

The wait region is registered with the kernel through
[io_uring_register_region] using *IORING_REGISTER_MEM_REGION* with
the *IORING_MEM_REGION_REG_WAIT_ARG* flag, so the same constraints
apply: *reg* must be page aligned, and the size of the region, *nr* \*
sizeof(struct io_uring_reg_wait) (64 bytes per entry), must be a
multiple of the page size. In other words, *nr* must be a multiple of
the page size divided by 64, which is 64 entries on 4 KiB pages, 256 on
16 KiB pages and 1024 on 64 KiB pages.

Because the region has to be installed before the ring can accept
waiters, the ring must be created with *IORING_SETUP_R_DISABLED* and
enabled with [io_uring_enable_rings] after the region has been
registered. A ring that is already enabled fails with *-EINVAL*. Only
one wait region may be registered per ring; a second attempt fails with
*-EBUSY*.

Registered waits cannot be used on rings created with
*IORING_SETUP_IOPOLL*. The region itself can be registered, but
[io_uring_submit_and_wait_reg] fails with *-EINVAL*.

Wait regions allow registering timeout and signal mask information that
can be reused across multiple wait operations without copying the data
for each call. This is used in conjunction with
[io_uring_submit_and_wait_reg] to reduce the overhead of wait
operations.

See [io_uring_register_region] for registering the underlying
memory region.

# RETURN VALUE

Returns 0 on success. On error, a negative errno value is returned,
which can be *-EINVAL* (invalid *nr* or alignment, or the ring was not
created with *IORING_SETUP_R_DISABLED*), *-EBUSY* (a wait region is
already registered), *-EFAULT* or *-EOVERFLOW* for a region that cannot
be pinned.

# SEE ALSO

[io_uring_submit_and_wait_reg], [io_uring_register_region],
[io_uring_register]
