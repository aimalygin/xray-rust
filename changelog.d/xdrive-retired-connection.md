- XDRIVE closes a retired storage connection when its last request ends at the
  same moment. Before, on x86-64 and on Apple silicon Macs, each side could
  leave the closing to the other, and the connection stayed open until the
  outbound's next request. Thanks to carlosqwqqwq for #503.
