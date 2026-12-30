"""A pipeline for Open WebUI's plugin server that needs no model: it turns the question round."""
class Pipeline:
    def __init__(self): self.name = "Backwards"
    async def on_startup(self): pass
    async def on_shutdown(self): pass
    def pipe(self, user_message, model_id, messages, body): return "backwards: " + user_message[::-1]
