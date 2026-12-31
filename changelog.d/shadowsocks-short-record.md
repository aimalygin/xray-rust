- Fix classic Shadowsocks AEAD connections failing in the middle of a download.
  When a read stopped inside a record of one or two bytes, the core took that
  record's data for the length of the next one: the connection broke, or the
  stream ended early without an error. The fault has been there since 0.12.0;
  Shadowsocks 2022 is not affected. Thanks to Hiyajomaho-num9 for finding it
  (#506).
