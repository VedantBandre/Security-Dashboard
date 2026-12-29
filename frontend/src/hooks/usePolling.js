import { useEffect, useState } from 'react';

import { useSession } from '../auth/SessionContext';

export default function usePolling(fetchData, initialData) {
    const { user, demo } = useSession();
    const savedSample = Boolean(demo?.workspace || (user?.role === 'viewer' && demo?.initialized_at));
    const [state, setState] = useState({
        data: initialData,
        loading: true,
        error: null,
        lastRefresh: null,
    });
    const [refreshCount, setRefreshCount] = useState(0);

    useEffect(() => {
        let active = true;
        let pending = false;

        function load() {
            if (pending) return;
            pending = true;
            Promise.resolve().then(fetchData).then((data) => {
                if (active) {
                    setState({ data, loading: false, error: null, lastRefresh: new Date() });
                }
            }).catch((error) => {
                if (active) {
                    setState((previous) => ({ ...previous, loading: false, error: error.message }));
                }
            }).finally(() => {
                pending = false;
            });
        }

        load();
        const id = savedSample ? null : setInterval(load, 5000);
        return () => {
            active = false;
            if (id !== null) clearInterval(id);
        };
    }, [fetchData, refreshCount, savedSample]);

    return { ...state, refresh: () => setRefreshCount((count) => count + 1) };
}
