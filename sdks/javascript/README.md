# DATARIN JavaScript SDK (Node.js 18+ ESM)

```js
import { createDatarinClient } from "./datarin-sdk.js";

const db = createDatarinClient({
  databaseUrl: process.env.DATABASE_URL, // https://db.example.com/v1/database/db_xxxx
  token: process.env.DATABASE_TOKEN,     // db_live_...
});

const res = await db.execute("SELECT id, name FROM items WHERE active = ? LIMIT 20", [1]);
console.log(res.rows, res.metrics);
```
