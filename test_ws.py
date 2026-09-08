import asyncio
import websockets
import json

async def test_ws():
    async with websockets.connect("ws://localhost:8000/ws/stream") as websocket:
        print("Connected")
        while True:
            message = await websocket.recv()
            print("Received:", message)

asyncio.run(test_ws())
