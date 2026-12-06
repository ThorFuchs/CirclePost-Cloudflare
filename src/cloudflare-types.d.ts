interface DurableObjectId {}

interface DurableObjectNamespace {
  idFromName(name: string): DurableObjectId;
  get(id: DurableObjectId): {
    fetch(request: Request): Promise<Response>;
  };
}


interface SqlStorageCursor<T extends Record<string, unknown> = Record<string, unknown>> {
  toArray(): T[];
}
interface SqlStorage {
  exec<T extends Record<string, unknown> = Record<string, unknown>>(query: string, ...bindings: unknown[]): SqlStorageCursor<T>;
}
interface DurableObjectStorage {
  sql: SqlStorage;
  transactionSync<T>(callback: () => T): T;
  sync(): Promise<void>;
}
interface DurableObjectState {
  id: DurableObjectId;
  storage: DurableObjectStorage;
  blockConcurrencyWhile<T>(callback: () => Promise<T> | T): Promise<T>;
}

