#!/usr/bin/env python3
"""Capture live traffic and classify it with the project's XGBoost model.

By default this monitors every TCP/UDP service between the configured Kali and
Windows hosts. Use --service-port to limit capture to a specific lab service.
"""

from live_flow_capture import main


if __name__ == "__main__":
    main(default_service_port=0)
