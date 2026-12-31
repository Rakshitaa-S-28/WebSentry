// Centralized API client for WebSentry.
// Uses relative `/api` by default so Vite's dev proxy forwards requests to
// FastAPI (http://127.0.0.1:8000). Override via VITE_API_BASE_URL in `.env`.
// Authentication uses HttpOnly SameSite=Lax cookies (`credentials: 'include'`),
// so JWT tokens are never exposed to JavaScript or stored in localStorage.

const API_BASE_URL = (import.meta.env.VITE_API_BASE_URL || '/api').replace(/\/$/, '');

export class ApiError extends Error {
  constructor(message, status, data = null) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.data = data;
  }
}

function buildQuery(params = {}) {
  const query = new URLSearchParams();
  Object.entries(params).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== '') {
      query.set(key, String(value));
    }
  });
  const str = query.toString();
  return str ? `?${str}` : '';
}

async function apiRequest(path, options = {}) {
  const { method = 'GET', body, headers = {}, signal } = options;
  const isFormData = typeof FormData !== 'undefined' && body instanceof FormData;
  const requestHeaders = {
    Accept: 'application/json',
    ...headers,
  };

  if (body !== undefined && !isFormData) {
    requestHeaders['Content-Type'] = 'application/json';
  }

  const response = await fetch(`${API_BASE_URL}${path}`, {
    method,
    headers: requestHeaders,
    credentials: 'include',
    signal,
    body: body === undefined ? undefined : isFormData ? body : JSON.stringify(body),
  });

  let data = null;
  const contentType = response.headers.get('content-type') || '';
  if (contentType.includes('application/json')) {
    data = await response.json();
  }

  if (!response.ok) {
    const detail =
      data && typeof data.detail === 'string'
        ? data.detail
        : `Request failed with HTTP ${response.status}`;
    throw new ApiError(detail, response.status, data);
  }

  return data;
}

/**
 * Call the FastAPI backend health-check endpoint (`GET /api/health`).
 * @returns {Promise<object>} Parsed JSON status payload from the backend.
 */
export async function checkBackendHealth() {
  return apiRequest('/health');
}

export const authApi = {
  register(payload) {
    return apiRequest('/auth/register', { method: 'POST', body: payload });
  },
  login(payload) {
    return apiRequest('/auth/login', { method: 'POST', body: payload });
  },
  logout() {
    return apiRequest('/auth/logout', { method: 'POST' });
  },
  me() {
    return apiRequest('/auth/me');
  },
};

export const scannersApi = {
  status(options = {}) {
    return apiRequest('/scanners/status', { signal: options.signal });
  },
};

export const assessmentsApi = {
  list(params = {}, options = {}) {
    return apiRequest(`/assessments${buildQuery(params)}`, { signal: options.signal });
  },
  getById(assessmentId, options = {}) {
    return apiRequest(`/assessments/${encodeURIComponent(assessmentId)}`, {
      signal: options.signal,
    });
  },
  createUrl(payload) {
    return apiRequest('/assessments', { method: 'POST', body: payload });
  },
  createUpload(formData) {
    return apiRequest('/assessments/upload', { method: 'POST', body: formData });
  },
  createUploadWithProgress(formData, onProgress) {
    return new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open('POST', `${API_BASE_URL}/assessments/upload`, true);
      xhr.withCredentials = true;
      xhr.setRequestHeader('Accept', 'application/json');

      if (xhr.upload && typeof onProgress === 'function') {
        xhr.upload.addEventListener('progress', (event) => {
          if (event.lengthComputable && event.total > 0) {
            onProgress(Math.min(100, Math.round((event.loaded / event.total) * 100)));
          }
        });
      }

      xhr.addEventListener('load', () => {
        let data = null;
        try {
          const contentType = xhr.getResponseHeader('content-type') || '';
          if (contentType.includes('application/json') && xhr.responseText) {
            data = JSON.parse(xhr.responseText);
          }
        } catch {
          data = null;
        }
        if (xhr.status >= 200 && xhr.status < 300) {
          resolve(data);
        } else {
          const detail =
            data && typeof data.detail === 'string'
              ? data.detail
              : `Upload failed with HTTP ${xhr.status}`;
          reject(new ApiError(detail, xhr.status, data));
        }
      });

      xhr.addEventListener('error', () => {
        reject(new ApiError('Network error during file upload.', 0));
      });
      xhr.addEventListener('abort', () => {
        reject(new ApiError('File upload was aborted.', 0));
      });

      xhr.send(formData);
    });
  },
  run(assessmentId) {
    return apiRequest(`/assessments/${encodeURIComponent(assessmentId)}/run`, {
      method: 'POST',
    });
  },
  getLogs(assessmentId, params = {}, options = {}) {
    return apiRequest(
      `/assessments/${encodeURIComponent(assessmentId)}/logs${buildQuery(params)}`,
      { signal: options.signal }
    );
  },
  cancel(assessmentId) {
    return apiRequest(`/assessments/${encodeURIComponent(assessmentId)}/status`, {
      method: 'PATCH',
      body: { status: 'cancelled' },
    });
  },
};

export const findingsApi = {
  list(params = {}, options = {}) {
    return apiRequest(`/findings${buildQuery(params)}`, { signal: options.signal });
  },
  getById(findingId, options = {}) {
    return apiRequest(`/findings/${encodeURIComponent(findingId)}`, {
      signal: options.signal,
    });
  },
  updateStatus(findingId, payload) {
    return apiRequest(`/findings/${encodeURIComponent(findingId)}`, {
      method: 'PATCH',
      body: payload,
    });
  },
};

export const reportsApi = {
  list(params = {}, options = {}) {
    return apiRequest(`/reports${buildQuery(params)}`, { signal: options.signal });
  },
  getById(reportId, options = {}) {
    return apiRequest(`/reports/${encodeURIComponent(reportId)}`, {
      signal: options.signal,
    });
  },
  generate(payload) {
    return apiRequest('/reports/generate', {
      method: 'POST',
      body: payload,
    });
  },
  async download(reportId) {
    const response = await fetch(
      `${API_BASE_URL}/reports/${encodeURIComponent(reportId)}/download`,
      {
        method: 'GET',
        credentials: 'include',
        headers: {
          Accept: 'application/pdf, application/json, application/octet-stream',
        },
      }
    );

    if (!response.ok) {
      let data = null;
      const contentType = response.headers.get('content-type') || '';
      if (contentType.includes('application/json')) {
        try {
          data = await response.json();
        } catch {
          data = null;
        }
      }
      const detail =
        data && typeof data.detail === 'string'
          ? data.detail
          : `Report download failed with HTTP ${response.status}`;
      throw new ApiError(detail, response.status, data);
    }

    const blob = await response.blob();
    const disposition = response.headers.get('content-disposition') || '';
    const match = disposition.match(/filename="?([A-Za-z0-9._-]+)"?/i);
    const filename = match ? match[1] : `websentry-report-${reportId}`;

    const blobUrl = URL.createObjectURL(blob);
    try {
      const link = document.createElement('a');
      link.href = blobUrl;
      link.download = filename;
      link.rel = 'noopener';
      document.body.appendChild(link);
      link.click();
      link.remove();
    } finally {
      window.setTimeout(() => URL.revokeObjectURL(blobUrl), 1000);
    }

    return { filename, size: blob.size, type: blob.type };
  },
};
