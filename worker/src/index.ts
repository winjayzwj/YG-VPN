import { createApp } from "./app.js";
import type { WorkerEnv } from "./types.js";

const app = createApp();

export default {
  fetch(request: Request, env: WorkerEnv, ctx: ExecutionContext): Promise<Response> {
    return Promise.resolve(app.fetch(request, env, ctx));
  },
} satisfies ExportedHandler<WorkerEnv>;
