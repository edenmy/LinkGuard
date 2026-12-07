// Reuse one IndexedDB connection for this service-worker lifetime.
let databasePromise;

function database() {
  if (!databasePromise) {
    databasePromise = new Promise((resolve, reject) => {
      const request = indexedDB.open('LinkGuardLists', 1);
      request.onupgradeneeded = () => request.result.createObjectStore('lists');
      request.onsuccess = () => {
        const db = request.result;
        db.onversionchange = () => { db.close(); databasePromise = null; };
        resolve(db);
      };
      request.onerror = () => { databasePromise = null; reject(request.error); };
    });
  }
  return databasePromise;
}

export async function getList(id) {
  const db = await database();
  return new Promise((resolve, reject) => {
    const request = db.transaction('lists').objectStore('lists').get(id);
    request.onsuccess = () => resolve(request.result || null);
    request.onerror = () => reject(request.error);
  });
}

export async function putList(id, buffer) {
  const db = await database();
  return new Promise((resolve, reject) => {
    const transaction = db.transaction('lists', 'readwrite');
    transaction.objectStore('lists').put(buffer, id);
    transaction.oncomplete = () => resolve();
    transaction.onerror = () => reject(transaction.error);
  });
}
