- `random`, `roundRobin` and `leastPing` balancers accept an object or `null`
  in `strategy.settings` and ignore its contents as Xray-core's empty strategy
  config does. Other JSON types are refused with the settings path; `leastLoad`
  continues to interpret its settings.
