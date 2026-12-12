- An HTTP proxy exchange now closes when the upstream response is truncated
  or forwarding it fails, even if the client is still uploading its request.
