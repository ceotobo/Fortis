# Browser behaviour checks (optional, not part of pytest)

`s2f13_check.js` loads `server/static/index.html` in a simulated browser
(jsdom) with a fake API, sends `/triage` and `/use`, and checks the replies stay
visible (S2-F13). Needs Node.js:

```
npm install jsdom
node desktop/tests/js/s2f13_check.js server/static/index.html
```

Expected: every value `true`. On the pre-fix `index.html` the two "reply"
checks print `false`.
