import { realpathSync } from 'node:fs';
import { basename, dirname, resolve } from 'node:path';

export function normalizeGitPath(value) {
    let path = String(value || '');
    if (process.platform === 'win32') path = path.replace(/\\/g, '/');
    path = path.replace(/\/+/g, '/');
    path = path.replace(/^(?:\.\/)+/, '');
    path = path.replace(/\/(?:\.\/)+/g, '/');
    if (path.length > 2 && path.endsWith('/.')) path = path.slice(0, -2);
    return path;
}

// realpathSync.native, not realpathSync: Git canonicalises through the OS
// (GetFinalPathNameByHandleW on Windows, realpath(3) elsewhere), so it lengthens
// 8.3 names and corrects case, while the JS walker only follows symlinks and
// echoes whatever spelling it was handed. Fall back to the JS walker when the
// native call cannot answer.
function nativeRealpath(path) {
    try {
        return realpathSync.native(path);
    } catch (error) {
        if (error?.code === 'ENOENT') throw error;
        return realpathSync(path);
    }
}

export function canonicalPath(path, { bestEffort = false } = {}) {
    let current = resolve(path);
    const tail = [];
    for (; ;) {
        try {
            return resolve(nativeRealpath(current), ...tail);
        } catch (error) {
            if (!bestEffort && error?.code !== 'ENOENT') throw error;
            const parent = dirname(current);
            if (parent === current) return resolve(path);
            tail.unshift(basename(current));
            current = parent;
        }
    }
}
