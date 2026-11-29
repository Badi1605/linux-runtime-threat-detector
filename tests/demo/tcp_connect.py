#!/usr/bin/env python3

import socket


def main():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        server.listen(1)

        destination = server.getsockname()

        print(
            f"TCP server listening on "
            f"{destination[0]}:{destination[1]}"
        )

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
            client.settimeout(5)
            client.connect(destination)

            connection, peer = server.accept()

            with connection:
                print(
                    f"TCP connection established: "
                    f"{peer[0]}:{peer[1]} -> "
                    f"{destination[0]}:{destination[1]}"
                )

        print("[SUCCESS] Local TCP test completed.")


if __name__ == "__main__":
    main()
