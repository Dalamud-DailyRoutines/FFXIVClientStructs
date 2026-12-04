from urllib.request import urlopen, Request
from urllib.error import HTTPError, URLError
from luminapie.definitions import (
    Definition,
    RepeatDefinition,
    get_definition,
    SemanticVersion,
)
from yaml import load, Loader
from zipfile import ZipFile
from tempfile import TemporaryFile
import time


def get_url(url, supress=False, retries=3, timeout=30):
    # type: (str, bool, int, int) -> bytes | None
    req = Request(url, headers={"User-Agent": "FFXIVClientStructs-IDA"})
    for attempt in range(retries):
        try:
            with urlopen(req, timeout=timeout) as resp:
                return resp.read()
        except HTTPError as e:
            if e.code in (429, 500, 502, 503, 504) and attempt + 1 < retries:
                time.sleep(attempt + 1)
                continue
            if not supress:
                print("HTTP Error code: ", e.code, " for url: ", url)
            return None
        except (URLError, TimeoutError, OSError) as e:
            if attempt + 1 < retries:
                time.sleep(attempt + 1)
                continue
            if not supress:
                reason = e.reason if isinstance(e, URLError) else e
                print("HTTP Reason: ", reason, " for url: ", url)
            return None
    return None


# TODO: Add the ability to use previous version schemas as well
def get_definitions(schema):
    # type: (SemanticVersion) -> dict[str, list[Definition]]
    exd_schema_map = {}
    url = "https://github.com/xivdev/EXDSchema/archive/refs/heads/latest.zip"
    data = get_url(url, supress=False)
    if data is None:
        raise RuntimeError(f"Failed to download EXDSchema from {url}")
    with TemporaryFile() as f:
        f.write(data)
        f.seek(0)
        schema_zip = ZipFile(f)

        for file in schema_zip.namelist():
            if file.endswith(".yml") and ".github" not in file:
                schema_yml = load(schema_zip.read(file), Loader=Loader)
                if "pendingFields" in schema_yml:
                    exd_schema_map[file.rsplit(".", 1)[0].rsplit("/")[1]] = schema_yml[
                        "pendingFields"
                    ]
                else:
                    exd_schema_map[file.rsplit(".", 1)[0].rsplit("/")[1]] = schema_yml[
                        "fields"
                    ]

    defs_map = {}
    for exd in exd_schema_map:
        defs = []
        for field in exd_schema_map[exd]:
            defin = get_definition(field)
            if isinstance(defin, RepeatDefinition):
                defs.extend(defin.flatten(""))
            else:
                defs.append(defin)
        defs_map[exd] = defs
    return defs_map
