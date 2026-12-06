
import os
import json
import time
import queue
import threading
import subprocess


class NativePolicyClient:

    def __init__(
        self,
        python_path,
        worker_path,
        environment,
        log_path
    ):

        self.lock = threading.Lock()
        self.messages = queue.Queue()

        self.log_file = open(
            log_path,
            "a",
            encoding="utf-8"
        )

        self.process = subprocess.Popen(
            [
                str(python_path),
                "-u",
                str(worker_path)
            ],
            env=environment,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=self.log_file,
            text=True,
            bufsize=1
        )

        self.reader = threading.Thread(
            target=self._read_output,
            daemon=True
        )

        self.reader.start()

        try:
            self._wait_for(
                "ZT_WORKER_READY",
                timeout=90
            )
        except Exception:
            self.close()
            raise

    def _read_output(self):

        for line in self.process.stdout:

            line = line.strip()

            if (
                line.startswith("ZT_RESULT:")
                or line == "ZT_WORKER_READY"
            ):

                self.messages.put(line)

        self.messages.put("__PROCESS_EXITED__")

    def _wait_for(self, prefix, timeout):

        deadline = time.monotonic() + timeout

        while True:

            remaining = (
                deadline - time.monotonic()
            )

            if remaining <= 0:
                raise TimeoutError(
                    "NeMo worker timeout"
                )

            try:
                line = self.messages.get(
                    timeout=remaining
                )
            except queue.Empty:
                raise TimeoutError(
                    "NeMo worker timeout"
                )

            if line == "__PROCESS_EXITED__":
                raise RuntimeError(
                    "NeMo worker exited"
                )

            if line.startswith(prefix):
                return line

    def evaluate(self, query):

        with self.lock:

            try:

                if self.process.poll() is not None:
                    raise RuntimeError(
                        "NeMo worker unavailable"
                    )

                self.process.stdin.write(
                    json.dumps({
                        "query": query
                    }) + "\n"
                )

                self.process.stdin.flush()

                response = self._wait_for(
                    "ZT_RESULT:",
                    timeout=150
                )

                return json.loads(
                    response[len("ZT_RESULT:"):]
                )

            except Exception as exc:

                # Terminate on timeout to prevent
                # stale responses being reused.

                self.close()

                return {
                    "decision": "ERROR",
                    "native_action_verified": False,
                    "error_type": type(exc).__name__
                }

    def close(self):

        if self.process.poll() is None:

            self.process.terminate()

            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()

        if not self.log_file.closed:
            self.log_file.close()
