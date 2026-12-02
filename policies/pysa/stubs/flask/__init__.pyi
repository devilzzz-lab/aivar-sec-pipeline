# Minimal trusted type stub so Pysa can resolve flask.request without installing Flask.
from typing import Any, Callable, Mapping

class Request:
    args: Mapping[str, str]
    form: Mapping[str, str]
    values: Mapping[str, str]
    headers: Mapping[str, str]
    cookies: Mapping[str, str]
    files: Mapping[str, Any]
    data: bytes
    json: Any
    path: str
    url: str
    def get_json(self, force: bool = ..., silent: bool = ...) -> Any: ...
    def get_data(self, as_text: bool = ...) -> Any: ...

request: Request

class Flask:
    def __init__(self, import_name: str, **kwargs: Any) -> None: ...
    def route(self, rule: str, **options: Any) -> Callable[[Callable[..., Any]], Callable[..., Any]]: ...
    def run(self, host: str = ..., port: int = ..., debug: bool = ..., **options: Any) -> None: ...
