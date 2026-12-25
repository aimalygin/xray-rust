- `leastLoad` balancers accept `regexp: true` tag costs, matched with the
  bounded `regex` engine as Go's `regexp.FindString` finds the first match, and
  Xray's automatic cost from the first decimal number in the matched text when
  `value` is absent, null or non-positive. Invalid regexes fail configuration
  parsing; explicit values remain bounded at 1000.
