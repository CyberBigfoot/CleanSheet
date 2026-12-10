import os

bind = "unix:/run/cleansheet/broker.sock"
umask = 0o007
workers = 1
threads = int(os.getenv("WORKERS", "2")) + 2
timeout = 480


def post_worker_init(worker):
    from broker import reap_previous

    reap_previous()
