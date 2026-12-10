# DATARIN Python SDK

Cài đặt thư viện phụ thuộc duy nhất:
```bash
pip install httpx
```

Sử dụng (Đồng bộ):
```python
import os
from datarin_sdk import DatarinClient

with DatarinClient(os.environ["DATABASE_URL"], os.environ["DATABASE_TOKEN"]) as db:
    res = db.execute("SELECT 1 AS ok")
    print(res["rows"], res["metrics"])
```

Sử dụng (Bất đồng bộ — tối ưu cho FastAPI & Telegram Bot):
```python
from datarin_sdk import AsyncDatarinClient

async with AsyncDatarinClient(os.environ["DATABASE_URL"], os.environ["DATABASE_TOKEN"]) as db:
    res = await db.execute("SELECT id, name FROM users LIMIT ?", [20])
```
