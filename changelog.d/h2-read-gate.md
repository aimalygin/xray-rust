- On a constrained host, the HTTP/2 connections of XHTTP and of the HTTP/2
  CONNECT outbound bound the response data they hold unread by pausing
  their socket reads. They pause together, at 8 MiB unread, and read again
  once readers have taken an eighth of it; what the server sends meanwhile
  waits in the kernel. Their windows are back to the standard host's: one
  download is again held only by its 4 MiB stream window. A stream whose
  reader has taken nothing for two seconds while the reads are paused stops
  counting, so a stopped app does not stop the other downloads. What such
  streams hold is bounded by their windows.
- On a Mac with the phone profile and an app reading 40 MiB/s, 110 and 256
  XHTTP flows peaked at 28–30 and 33–39 MiB, against 35 and 44–47 with the
  smaller windows.
- Costs:
  - with many flows and an app slower than the server, about 5 % more
    instructions per byte;
  - while the reads are paused, new streams' response headers wait as
    well.
