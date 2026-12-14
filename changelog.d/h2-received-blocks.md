- XHTTP over HTTP/2 copies response data that waits for its reader end to
  end into shared 16 KiB blocks, rather than one allocation per frame. On a
  Mac with the phone profile and 110–256 flows, this takes 2–6 MiB off the
  peak process footprint for the same amount of waiting data. A response
  that waits for nothing holds no block.
