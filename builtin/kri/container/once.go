package container

// Read-once files (deliver: once): the host removes each the first time anything reads it.
// firstRead calls gone once p has been read (opened and read, or opened and closed without a
// write), from a watch on the host's own file (Linux inotify: the container reads it through a
// read-only bind mount of the same tmpfs, so the host sees the read). A file already watched
// is not watched twice. Tests replace it.
var firstRead = watchFirstRead
