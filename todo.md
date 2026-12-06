# TODO

## Download: avoid leftover partial files on SD card

- [ ] File is created on SD card even when the download fails (`main/data_downloader.cpp:21` opens with `fopen(..., "wb")` before HTTP starts; on failure it only closes it, no `remove()`).
- [ ] Leftover partial/empty file masks failures: `main/download_mgr.cpp:87` treats any existing file as "already available" and skips re-download.
- [ ] Fix: download to `<name>.part`, then `rename()` to the final name on success; `remove()` the temp file on failure.
