"""Single-command entrypoint for the HOTPURSUIT prototype."""

import os

import uvicorn


def main() -> None:
    port = int(os.environ.get("PORT", "8000"))
    host = os.environ.get("HOST", "0.0.0.0" if "PORT" in os.environ else "127.0.0.1")
    print(f"Starting HOTPURSUIT demo at http://{host}:{port}")
    uvicorn.run("app.main:app", host=host, port=port, workers=1, reload=False)


if __name__ == "__main__":
    main()
