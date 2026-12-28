import { createRoot } from 'react-dom/client';
import App from './App.tsx';
import { ToastOverlayApp } from './components/ToastOverlayApp.tsx';
import './index.css';

const view = new URLSearchParams(window.location.search).get('view');

createRoot(document.getElementById('root')!).render(
  view === 'toast' ? <ToastOverlayApp /> : <App />
);
