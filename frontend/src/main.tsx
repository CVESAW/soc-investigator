import React, { useEffect, useState } from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import { parseHash, PopoutRoute } from "./popout/route";
import { PopoutRoot } from "./popout/PopoutRoot";
import "./styles.css";

// One bundle, two roles. A bare URL is the full application; a hash route is
// a single panel that was popped out into its own browser window.
function Root() {
  const [route, setRoute] = useState<PopoutRoute | null>(() => parseHash(location.hash));

  useEffect(() => {
    const onHashChange = () => setRoute(parseHash(location.hash));
    window.addEventListener("hashchange", onHashChange);
    return () => window.removeEventListener("hashchange", onHashChange);
  }, []);

  return route ? <PopoutRoot route={route} /> : <App />;
}

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <Root />
  </React.StrictMode>,
);
