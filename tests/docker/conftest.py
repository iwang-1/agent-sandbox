import os, pytest

def pytest_collection_modifyitems(items):
    if os.environ.get("SANDBOX_DOCKER_TESTS") != "1":
        skip = pytest.mark.skip(reason="set SANDBOX_DOCKER_TESTS=1 (CI does) to run container tests")
        for i in items:
            if "tests/docker" in str(i.fspath).replace("\\", "/"): i.add_marker(skip); i.add_marker(pytest.mark.docker)
