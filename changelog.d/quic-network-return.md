- Flows over Hysteria and XHTTP over HTTP/3 work again within about a second
  of the network's return, once the host reports the change. After an outage
  of 15 seconds they could go on failing for another 8 to 15. XDRIVE over
  HTTP/3 and MASQUE take the same changes. There were three reasons:
  - an open connection announced its new address with a single packet, and if
    that was lost sent the next one only after the delay it had backed off to
    in the outage. It now starts that delay over;
  - a connection being dialed when the network went away kept its socket and
    its delay, up to 16 seconds, and new flows waited for it. Every reported
    change now starts such a dial afresh;
  - after an outage longer than the idle timeout, 30 seconds by default, new
    flows were given a connection the server had already dropped, except on
    MASQUE. They now get a new one.
