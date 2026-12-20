# Gateway request rate and model allowances

[Sections 6.7 and 6.10](2026-12-17-msb-server-design.md#67-the-llm-gateway) specify rolling limits, live request rate and model usage. A user should be able to tell which allowance they are approaching and how much traffic has reached the gateway recently.

- Extend `GET /api/v1/gateway` with `requests_last_minute`. Count admitted calls with a start time in the last 60 seconds. Keep the existing 24-hour requests, errors and session usage. Admins see all gateway activity. Other callers see only their own totals and sessions. Use one time reference per response.
- Extend each granted record in `GET /api/v1/models` with `requests_used` and `request_limit`. Expose the caller's rolling 24-hour request count and charged token sum, including pending reservations, with the same window and scope as enforcement. Admins see their own model usage too. Return explicit zero for unlimited caps. Preserve existing grant checks and the private provider configuration boundary. Never count rejections before reservation.
- Show those figures on Gateway and Models in both modes. Label the time periods. Pair usage with its corresponding limit and distinguish unlimited from unavailable. Keep model grant details confined to admins. Preserve existing API consumers and the live approval gates.
