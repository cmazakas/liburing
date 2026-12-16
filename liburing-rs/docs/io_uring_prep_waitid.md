Prepare a waitid request

# DESCRIPTION

The [io_uring_prep_waitid] function prepares a waitid request. The
submission queue entry *sqe* is setup to use the *idtype* and *id*
arguments select the child(ren), and *options* to specify the child
state changes to wait for. Upon successful return, it fills *infop* with
information of the child process, if any. *flags* sets io_uring modifier
flags. Pass **0** for a standard single-shot request, or a bitwise OR of
the following flags (available since kernel 7.5):

**IORING_WAITID_MULTISHOT**\
Keep the request armed and post a CQE for each child state change. The
kernel sets **IORING_CQE_F_MORE** in *cqe-\>flags* while the request
stays armed. *cqe-\>res* contains the size of the child state data. The
request ends on error, including **-ECHILD** when no matching children
remain and **-ENOBUFS** when no provided buffer is available. *infop*
must be **NULL**, and **WNOWAIT** is not allowed. You must combine this
flag with either **IORING_WAITID_CQE32** or **IOSQE_BUFFER_SELECT** in
*sqe-\>flags*. With **IOSQE_BUFFER_SELECT**, the kernel writes a
*siginfo_t* into a provided buffer from *sqe-\>buf_group*.

**IORING_WAITID_CQE32**\
Write child state into *cqe-\>big_cqe* as a *struct
io_uring_waitid_info*:

``` c
struct io_uring_waitid_info {
    __u32 pid;
    __u32 uid;
    __s32 status;
    __s32 code;
};
```

> Requires a ring created with **IORING_SETUP_CQE32** or
> **IORING_SETUP_CQE_MIXED**. *infop* must be **NULL**. Not allowed with
> **IOSQE_BUFFER_SELECT** or **IORING_WAITID_RUSAGE**. Works in both
> single-shot and multishot mode. In single-shot mode with **WNOHANG**,
> *pid* is **0** if no child is ready.

**IORING_WAITID_RUSAGE**\
Also return a *struct rusage* for the child. In single-shot mode, set
*sqe-\>addr* to the *struct rusage* pointer. In multishot mode, the
kernel writes *struct rusage* right after *siginfo_t* in the provided
buffer. Not allowed with **IORING_WAITID_CQE32**.

This function prepares an async [waitid](https://man7.org/linux/man-pages/man2/waitid.2.html) request. See that man page
for details.

Available since kernel 6.7.

# RETURN VALUE

None

# ERRORS

The CQE *res* field will contain the result of the operation. See the
related man page for details on possible values. Note that where
synchronous system calls will return **-1** on failure and set *errno*
to the actual error value, io_uring never uses *errno*. Instead it
returns the negated *errno* directly in the CQE *res* field.

# SEE ALSO

[io_uring_get_sqe], [io_uring_submit],
[io_uring_multishot], [waitid](https://man7.org/linux/man-pages/man2/waitid.2.html)
