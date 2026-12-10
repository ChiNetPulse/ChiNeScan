import { settleForceLayout, type GraphEdge, type GraphNode } from './graph-data';

type Request = { nodes: GraphNode[]; edges: GraphEdge[] };
type Response = Array<{ id: string; x: number; y: number; z: number }>;
type WorkerScope = {
  onmessage: ((event: MessageEvent<Request>) => void) | null;
  postMessage: (message: Response) => void;
};

const workerScope = globalThis as unknown as WorkerScope;
workerScope.onmessage = (event) => {
  const { nodes, edges } = event.data;
  settleForceLayout(nodes, edges);
  workerScope.postMessage(nodes.map(({ id, x, y, z }) => ({ id, x, y, z })));
};
