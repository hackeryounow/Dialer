"""
coresimrunner — trimmed package for the UEPhone desktop sidecar.

Only the modules needed by the simulated-phone dialer are kept:
config_loader, phone_sim (GTP-U tunnel + SIP UA + session manager) and
integration (NGAP/S1AP gNB/UE stacks).
"""

__version__ = "0.1.0"
