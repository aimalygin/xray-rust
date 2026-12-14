- On a constrained host, the HTTP/2 connections of XHTTP and of the HTTP/2
  CONNECT outbound bound the response data they hold unread by pausing
  their socket reads. They pause together, at 8 MiB unread, and read again
  once readers have taken an eighth of it; what the server sends meanwhile
  waits in the kernel. Their windows are back to the standard host's: one
  download is again held only by its 4 MiB stream window.
- On the mobile profiles a download whose app has read nothing for 5 s can
  be reset when it leaves the others no room: the reads have stayed paused
  for 5 s, or such downloads hold more than half of the 8 MiB when the reads
  pause. The app then sees that connection closed.
- On a Mac with the phone profile and an app reading 40 MiB/s, 110 and 256
  XHTTP flows peak at about 30 and 35–39 MiB, against 35 and 44–47 with the
  smaller windows.
- Costs:
  - with many flows and an app slower than the server, about 5 % more
    instructions per byte;
  - while the reads are paused, new streams' response headers wait as
    well.
