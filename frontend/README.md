# CyberPulse Frontend

React + TypeScript + Vite application for the CyberPulse platform.

## Requirements

- Node.js 20.19+ or 22.12+.
- npm 10+ recommended.
- CyberPulse Backend available at `http://127.0.0.1:8000` for local development.

## Setup

```powershell
Set-Location frontend
Copy-Item .env.example .env
npm install
npm run typecheck
npm test
npm run build
npm run dev
```

Vite runs at `http://localhost:5173`. Requests to `/api` are proxied to the Backend at `http://127.0.0.1:8000`.

Set `VITE_API_BASE_URL` in `.env` when the Backend is hosted at a different origin. The Backend must allow the frontend origin through its CORS policy when a direct cross-origin URL is used.

## Implemented foundation

- React, TypeScript and Vite.
- Tailwind CSS 4 with shared CyberPulse theme tokens.
- Protected routing and sign-in screen.
- Shared API request helper and typed API contracts.
- Shared application shell and navigation.
- Persistent Chat UI using real Chat API endpoints.
- Loading and error components.
- Reserved Dashboard route and feature boundary.

An NLP service must be configured by the Backend for successful assistant responses. When NLP is unavailable, the Backend saves the user message and returns a service error; the UI reloads history so the submitted message remains visible. No static assistant reply is presented as a real response.

## Token storage note

The current foundation stores the short-lived bearer token in `sessionStorage` so the browser session can be restored on refresh. This is a pragmatic integration for the existing bearer-token API, not an HttpOnly-cookie design. Production deployment should review the token-storage threat model and consider a Backend-managed secure cookie/BFF approach.
