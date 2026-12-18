Prepare a copy_file_range request

# DESCRIPTION

The [io_uring_prep_copy_file_range] function prepares a
copy_file_range request. The submission queue entry *sqe* is setup to
copy up to *nbytes* bytes from the file descriptor *fd_in* at offset
*off_in* to the file descriptor *fd_out* at offset *off_out*. Both file
descriptors must refer to regular files.

Both *off_in* and *off_out* must be explicit, non-negative offsets
(passing a negative offset, including -1, fails with **-EINVAL**). The
file positions of *fd_in* and *fd_out* are neither read nor modified.

*flags* must be 0, or **SPLICE_F_FD_IN_FIXED** in which case *fd_in* is
an index into the registered file table. Use **IOSQE_FIXED_FILE** in the
SQE flags to make *fd_out* a registered file.

A single request copies at most **MAX_RW_COUNT** bytes (INT_MAX rounded
down to the page size); larger values of *nbytes* are clamped. As with
[copy_file_range](https://man7.org/linux/man-pages/man2/copy_file_range.2.html), fewer bytes than requested may be copied, and
the caller should loop. A result smaller than *nbytes* (including when
*nbytes* exceeds **MAX_RW_COUNT**) breaks an **IOSQE_IO_LINK** chain;
use **IOSQE_IO_HARDLINK** if the chain should continue.

The filesystem may implement the copy by sharing extents (reflink) or by
a server-side copy, in which case no data is read into memory.
Cancelling a request that has already started stops a byte copy early,
completing it with the number of bytes copied so far, or fails it with
**-EINTR** if the filesystem cannot report partial progress. A copy that
shares extents may run to completion regardless.

This function prepares an async [copy_file_range](https://man7.org/linux/man-pages/man2/copy_file_range.2.html) request. See that
man page for details.

# RETURN VALUE

None

# ERRORS

The CQE *res* field will contain the number of bytes copied, or a
negative error value. Note that where synchronous system calls will
return **-1** on failure and set *errno* to the actual error value,
io_uring never uses *errno*. Instead it returns the negated *errno*
directly in the CQE *res* field. See [copy_file_range](https://man7.org/linux/man-pages/man2/copy_file_range.2.html) for the
possible errors.

# SEE ALSO

[io_uring_get_sqe], [io_uring_submit], [io_uring_enter],
[io_uring_prep_splice], [copy_file_range](https://man7.org/linux/man-pages/man2/copy_file_range.2.html)
