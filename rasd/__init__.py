# SPDX-License-Identifier: AGPL-3.0-or-later
"""Rasd - AI-assisted, exploit-aware vulnerability validation engine.

Rasd (رصد) maps new public exploit disclosures to the assets you are
authorized to test, triages proof-of-concept quality with an LLM, and
validates findings inside an isolated sandbox.

Authorized testing only. You are responsible for having explicit, written
permission for every target you point Rasd at.
"""

__version__ = "0.1.0"
__all__ = ["__version__"]
