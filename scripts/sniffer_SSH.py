#!/usr/bin/env python3
"""Capture SSH traffic on TCP/22 and classify flows with project XGBoost."""

from live_flow_capture import main


if __name__ == "__main__":
    main(default_service_port=22)
