/**
 * Minimal zero-dependency IndexedDB object-store helpers shared by
 * browser-local persistence modules.
 */

export interface IndexedDbStoreConfig {
  dbName: string;
  storeName: string;
  version: number;
  keyPath: string;
}

export function resolveIndexedDbFactory(explicit?: IDBFactory | null): IDBFactory | null {
  if (explicit !== undefined) {
    return explicit;
  }
  if (typeof globalThis !== 'undefined' && 'indexedDB' in globalThis && globalThis.indexedDB) {
    return globalThis.indexedDB;
  }
  return null;
}

export function openIndexedDbStore(
  factory: IDBFactory,
  config: IndexedDbStoreConfig,
): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    try {
      const request = factory.open(config.dbName, config.version);
      request.onupgradeneeded = () => {
        const db = request.result;
        if (!db.objectStoreNames.contains(config.storeName)) {
          db.createObjectStore(config.storeName, { keyPath: config.keyPath });
        }
      };
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error ?? new Error('IndexedDB open failed'));
    } catch (error) {
      reject(error);
    }
  });
}

export async function readIndexedDbStore<T>(
  factory: IDBFactory,
  config: IndexedDbStoreConfig,
  operationLabel: string,
  run: (store: IDBObjectStore) => IDBRequest<T>,
): Promise<T> {
  const db = await openIndexedDbStore(factory, config);
  try {
    return await new Promise<T>((resolve, reject) => {
      const tx = db.transaction(config.storeName, 'readonly');
      const request = run(tx.objectStore(config.storeName));
      request.onsuccess = () => resolve(request.result);
      request.onerror = () =>
        reject(request.error ?? new Error(`IndexedDB ${operationLabel} failed`));
      tx.onerror = () =>
        reject(tx.error ?? new Error(`IndexedDB ${operationLabel} transaction failed`));
    });
  } finally {
    db.close();
  }
}

export async function writeIndexedDbStore(
  factory: IDBFactory,
  config: IndexedDbStoreConfig,
  operationLabel: string,
  mutateStore: (store: IDBObjectStore) => void,
): Promise<void> {
  const db = await openIndexedDbStore(factory, config);
  try {
    await new Promise<void>((resolve, reject) => {
      const tx = db.transaction(config.storeName, 'readwrite');
      mutateStore(tx.objectStore(config.storeName));
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error ?? new Error(`IndexedDB ${operationLabel} failed`));
      tx.onabort = () => reject(tx.error ?? new Error(`IndexedDB ${operationLabel} aborted`));
    });
  } finally {
    db.close();
  }
}
