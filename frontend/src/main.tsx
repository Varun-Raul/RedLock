import { StrictMode } from "react"
import { createRoot } from "react-dom/client"
import { api, isMock } from "./api"
import { CampaignList } from "./CampaignList"
import { CampaignPage } from "./CampaignPage"
import { useHash, useLoad } from "./hooks"
import "./style.css"

function App() {
  const id = useHash().match(/^#\/campaigns\/([^/]+)$/)?.[1]
  const me = useLoad("me", api.me)
  return (
    <>
      <header className="top">
        <a href="#/" className="brand">Heimdall</a>
        {isMock && <span className="sample">Sample data. Every new run replays the same recorded result.</span>}
        <span className="who">{me.data?.display_name}</span>
      </header>
      {id ? (
        <CampaignPage key={id} id={decodeURIComponent(id)} canDecide={me.data?.role === "REVIEWER"} />
      ) : (
        <CampaignList />
      )}
    </>
  )
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
)
