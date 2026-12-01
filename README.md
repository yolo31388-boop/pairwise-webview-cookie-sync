# pairwise-webview-cookie-sync

## 领域

应用开发

## 主题

内嵌浏览器会话与票据幂等

## 说明

会话按共享存储同步、票据按幂等消费、返回按导航栈桥接。

## 目录

- `mobile/__init__.py`
- `mobile/wvcookie.py`：15 个待实现函数，当前全部抛出 `NotImplementedError`
- `tests/test_wvcookie.py`：15 个参数化用例
- `conftest.py`：把仓库根目录加入 `sys.path`

## 运行

```bash
python -m pytest -q
```

初始状态：15 个用例全部失败。
