import React from 'react';
import ReactDOM from 'react-dom/client';
import { App } from './ui/App';
import './ui/styles.css';
import './ui/redesign-v2.css';

const root = ReactDOM.createRoot(document.getElementById('root')!);
if (import.meta.env.DEV && window.location.pathname === '/__dev/scene-stress') {
  void import('./ui/DevSceneStressHarness').then(({ DevSceneStressHarness }) => {
    root.render(<React.StrictMode><DevSceneStressHarness /></React.StrictMode>);
  });
} else {
  root.render(<React.StrictMode><App /></React.StrictMode>);
}
