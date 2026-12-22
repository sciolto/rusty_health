"""Starts snmpsim for tests/compare.py --live."""
# python 3.14 does not create an event loop on its own any more
import asyncio, sys
asyncio.set_event_loop(asyncio.new_event_loop())
from snmpsim.commands.responder import main
sys.exit(main())
