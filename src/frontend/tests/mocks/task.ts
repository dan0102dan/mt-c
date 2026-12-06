// MessageChannel and timers have different task queues. A task queued here
// verifies yielding without assuming which queue a JavaScript runtime drains first.
export function scheduleTask(callback: () => void): () => void {
  const channel = new MessageChannel();
  const cancel = () => {
    channel.port1.close();
    channel.port2.close();
  };
  channel.port1.onmessage = () => {
    cancel();
    callback();
  };
  channel.port2.postMessage(null);
  return cancel;
}
