import { createPQC } from "./api.js";

export * from "./types.js";

/** The pqckit API. Every method is asynchronous. */
export const PQC = createPQC();
export default PQC;
