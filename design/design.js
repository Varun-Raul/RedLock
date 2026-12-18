// One layout for native Figma layers and the offline walkthrough.
const native = typeof figma !== "undefined"
const ink = "#13243a", muted = "#54677e", teal = "#006c60", white = "#ffffff"
const red = "#b63441", line = "#e1e7ee", mint = "#b1f4d8"
const pages = ["Release overview", "Validation evidence", "Final review", "Decision receipt"]
const decisions = ["Hold release", "Request more evidence", "Accept risk"]
let frame

function paint(hex) {
  const [r,g,b] = hex.slice(1).match(/../g).map(v => parseInt(v,16)/255)
  return [{type:"SOLID",color:{r,g,b}}]
}

function box(name,x,y,w,h,color=white,radius=12) {
  if (native) {
    const layer = figma.createRectangle()
    frame.appendChild(layer)
    layer.name = name
    layer.resize(w,h)
    layer.x = x
    layer.y = y
    layer.fills = paint(color)
    layer.cornerRadius = radius
    return
  }
  const el = document.createElement("div")
  Object.assign(el.style,{left:x+"px",top:y+"px",width:w+"px",height:h+"px",
    background:color,borderRadius:radius+"px"})
  frame.appendChild(el)
}

function label(value,x,y,size=16,color=ink,bold=false) {
  if (native) {
    const text = figma.createText()
    frame.appendChild(text)
    text.fontName = {family:"Inter",style:bold?"Bold":"Regular"}
    text.fontSize = size
    text.characters = value
    text.fills = paint(color)
    text.x = x
    text.y = y
    return
  }
  const el = document.createElement("span")
  el.textContent = value
  Object.assign(el.style,{left:x+"px",top:y+"px",fontSize:size+"px",color,fontWeight:bold?700:400})
  frame.appendChild(el)
}

function link(title,x,y,w,h,page,choice=0) {
  if (native) {
    box(title+" link",x,y,w,h,white,0)
    const area=frame.children[frame.children.length-1]
    area.opacity=0.001
    routes.push({area,page,choice})
    return
  }
  const hit = document.createElement("button")
  hit.setAttribute("aria-label",title)
  Object.assign(hit.style,{left:x+"px",top:y+"px",width:w+"px",height:h+"px"})
  hit.onclick = () => page===4 ? island() : render(page,choice)
  frame.appendChild(hit)
}

function action(title,x,y,w,page,choice=0,primary=true) {
  box(title,x,y,w,48,primary?teal:"#e8eff4",8)
  label(title,x+18,y+14,15,primary?white:ink,true)
  link(title,x,y,w,48,page,choice)
}

const routes = []
const stops = [[348,495,"Metrics",0],[708,317,"Evidence",1],[1080,493,"Review",2]]
let roverX = 720, roverY = 640, onIsland = false

function island() {
  onIsland = true
  if(native) {
    frame = figma.createFrame()
    frame.name = "Release Island"
    frame.resize(1440,900)
    frame.x = -1510
  } else {
    frame = document.querySelector("main")
    frame.replaceChildren()
    Object.assign(frame.style,{width:"1440px",height:"900px"})
    fit()
  }
  box("Lagoon",0,0,1440,900,"#8ad9df",0)
  function polygon(points,color) {
    if(native) {
      const shape = figma.createVector()
      frame.appendChild(shape)
      const x = Math.min(...points.map(p=>p[0])), y = Math.min(...points.map(p=>p[1]))
      shape.vectorPaths=[{windingRule:"NONZERO",data:"M "+points.map(p=>(p[0]-x)+" "+(p[1]-y)).join(" L ")+" Z"}]
      shape.x=x
      shape.y=y
      shape.fills=paint(color)
      shape.strokes=[]
    } else {
      box("Facet",0,0,1440,900,color,0)
      frame.lastChild.style.clipPath="polygon("+points.map(p=>p[0]+"px "+p[1]+"px").join(",")+")"
      frame.lastChild.style.pointerEvents="none"
    }
  }
  function block(x,y,w,h,top,left,right) {
    const d=w/2
    polygon([[x-w,y],[x,y+d],[x,y+d+h],[x-w,y+h]],left)
    polygon([[x+w,y],[x,y+d],[x,y+d+h],[x+w,y+h]],right)
    polygon([[x-w,y],[x,y-d],[x+w,y],[x,y+d]],top)
  }
  for(let i=0;i<58;i++) box("Ripple",i*317%1410,85+i*73%770,12+i%5*7,3,"#bcf4ef",1)
  block(720,478,651,12,"#60b8c1","#60b8c1","#60b8c1")
  block(720,425,620,51,"#ffe6a6","#d59e69","#b57c57")
  block(720,418,592,9,"#a8d875","#84bc6a","#70a56b")
  block(720,417,492,2,"#fff1c6","#ffe4a8","#ffe4a8")
  block(720,416,403,4,"#a8d875","#84bc6a","#70a56b")
  for(const [x,y] of [[493,354],[555,321],[850,301],[900,338],[592,457],[848,462],[463,537],[938,542],[620,584],[798,553],[527,478]]) {
    box("Trunk",x-5,y-33,10,38,"#885c43",0)
    polygon([[x-29,y-18],[x,y-95],[x,y-4]],"#238469")
    polygon([[x+29,y-18],[x,y-95],[x,y-4]],"#136050")
  }
  stops.forEach(([x,y,title,page])=>{
    block(x,y-42,92,37,"#faf0cd","#e4b77a","#bc825b")
    if(page===0) {
      for(let i=0;i<3;i++) block(x-46+i*45,y-76-i*25,20,43+i*25,"#b9fcff","#269bba","#246187")
    } else {
      block(x,y-125,54,78,"#fff9e0","#fff2bc","#f4b672")
      block(x,y-137,64,15,"#ff8859","#ee583e","#b53837")
      block(x,y-168,33,32,"#a4f3f5","#38748c","#1c405c")
      block(x,y-180,42,12,"#ffac65","#f45138","#be3838")
      if(page===2) box("Gate",x+8,y-86,22,39,ink,3)
    }
    box(title,x-100,y+19,200,51,ink,24)
    label(title+"    →",x-58,y+32,20,white,true)
    link(title,x-100,y+19,200,51,page)
  })
  box("Brand",38,32,332,95,ink,18)
  label("HEIMDALL",61,46,24,mint,true)
  label("Release Island   /   WelHire v4.2",61,84,17,white)
  box("Alert",1117,32,285,58,"#ffedcf",24)
  label("1 critical regression   →",1147,50,18,"#972e24",true)
  link("Critical regression",1117,32,285,58,1)
  box("Instructions",368,806,704,58,ink,25)
  label(native?"Select a station to explore this demo release":"Arrow keys or WASD to drive   •   Enter to open   •   Or select a station",native?527:427,824,17,white,true)
  box("Rover",roverX-32,roverY-16,64,36,ink,12)
  box("Hull",roverX-24,roverY-25,48,41,"#ff6c39",10)
  box("Glass",roverX-17,roverY-19,34,18,ink,6)
  if(!native) {
    const parts=Array.from(frame.children).slice(-3)
    frame.moveRover=(dx,dy)=>{
      const x=roverX+dx,y=roverY+dy
      if(Math.abs(x-720)+2*Math.abs(y-418)>577) return
      roverX=x
      roverY=y
      for(const part of parts) {
        part.style.left=parseInt(part.style.left)+dx+"px"
        part.style.top=parseInt(part.style.top)+dy+"px"
      }
    }
  }
  return frame
}

function drive(event) {
  if(!onIsland || event.target.tagName==="BUTTON") return
  const moves={arrowleft:[-14,0],arrowright:[14,0],arrowup:[0,-14],arrowdown:[0,14]}
  const key=event.key.toLowerCase()
  const aliases={a:"arrowleft",d:"arrowright",w:"arrowup",s:"arrowdown"}
  const move=moves[aliases[key]||key]
  if(move) {
    event.preventDefault()
    frame.moveRover(...move)
  }
  if(key==="enter") {
    const stop=stops.find(([x,y])=>Math.hypot(x-roverX,y-roverY)<135)
    if(stop) render(stop[3])
  }
}

function overview() {
  const metrics = [
    ["Review time saved","75%","12 vs 48 min per run",teal],
    ["Validation precision","90%","9 of 10 confirmed by reviewers",ink],
    ["Policy coverage","92%","46 of 50 cases evaluated",ink],
    ["New regressions","1","Critical · tenant isolation",red]
  ]
  metrics.forEach(([title,value,detail,color],i)=>{
    const x = 60+i*334
    box(title,x,206,318,150)
    label(title,x+22,226,16,muted,true)
    label(value,x+22,251,40,color,true)
    label(detail,x+22,319,15,muted)
  })
  box("Evidence funnel",60,380,810,320)
  label("How 48 signals became 3 review items",86,406,21,ink,true)
  const stages = [["Raw signals",48],["Distinct signals",18],["Evidence supported",9],["Needs a decision",3]]
  stages.forEach(([name,n],i)=>{
    const y=463+i*54
    label(name,86,y,16)
    box("Track",284,y,486,21,"#edf2f6",5)
    box(name,284,y,486*n/48,21,i===3?"#e28446":teal,5)
    label(String(n),795,y,17,ink,true)
  })
  box("Coverage",890,380,490,320)
  label("Agent coverage",916,406,21,ink,true)
  ;[["Authorization","18 / 20"],["Code review","16 / 16"],["Dependencies","12 / 14"]].forEach(([name,n],i)=>{
    label(name,916,460+i*46)
    label(n,1270,460+i*46,16,teal,true)
  })
  box("Gap",916,607,436,65,"#fff3e1",8)
  label("4 skipped cases need fixtures.\nSkipped cases count against coverage.",932,619,15,"#85490e")
  box("Priority finding",60,724,1320,132)
  label("CRITICAL     /     NEW IN v4.2",86,744,14,red,true)
  label("Candidate search returned another tenant's record",86,772,23,ink,true)
  label("AUTH-017    ·    Recruiter scope    ·    Independent check complete",86,814,15,muted)
  action("Inspect evidence  →",1144,766,207,1)
}

function evidence() {
  box("Fixture replay",60,206,845,610)
  label("AUTH-017    /    Tenant isolation",90,236,24,ink,true)
  label("Recruiters may only see candidates belonging to their company.",90,283,17,muted)
  ;["Test case","v4.1","v4.2"].forEach((t,i)=>label(t,[90,568,741][i],355,15,muted,true))
  ;["Company X recruiter sees X records","Company X recruiter sees zero Y records","Company Y recruiter sees Y records"].forEach((name,i)=>{
    const y=404+i*76
    box("Separator",90,y-17,780,1,line,0)
    label(name,90,y)
    label("Pass",568,y,16,teal,true)
    label(i===1?"Fail · 1 record":"Pass",741,y,16,i===1?red:teal,true)
  })
  box("Validator result",90,641,780,131,"#e6f5f2")
  label("Independent replay  /  synthetic fixture T-02",110,663,17,teal,true)
  label("The validator compared returned tenant IDs with the approved scope.\nThe same fixture passed on v4.1. The cause is still unconfirmed.",110,704,16)
  box("Actions",925,206,455,610)
  label("Review brief",953,236,22,ink,true)
  label("Potential impact",953,308,16,muted,true)
  label("Recruiters could see candidate data\nfrom another company.",953,343,18)
  label("Recommended change",953,447,16,muted,true)
  label("Enforce tenant scope in the search\nservice. Rerun all three cases on the\ncorrected build.",953,484,18)
  label("Fix verification pending",953,610,16,red,true)
  action("Review release  →",953,730,210,2)
}

function review(page,choice) {
  box("Decision panel",60,206,840,610)
  label(page===2?"Release v4.2 requires a decision":"Decision recorded in this preview",90,242,26,ink,true)
  label("WelHire   /   v4.1 → v4.2   /   Run 042",90,294,17,muted)
  ;[["Critical","AUTH-017","Tenant isolation regression"],["High","DEP-008","Dependency update pending"],["Medium","CODE-012","Logging policy exception"]].forEach(([severity,id,title],i)=>{
    const y=379+i*77
    box("Divider",90,y-20,780,1,line,0)
    label(severity,90,y,16,i?muted:red,true)
    label(id,230,y,16,muted)
    label(title,398,y,17,ink,true)
  })
  label("4 cases skipped   ·   6 supported findings already tracked",90,637,17,muted)
  action("View critical evidence",90,725,220,1,0,false)
  box("Disposition",920,206,460,610)
  label(page===2?"Final human checkpoint":"Reviewer decision",950,245,22,ink,true)
  if(page===2) {
    label("Recommended · Hold release until the\ncritical finding passes verification.",950,313,17,muted)
    decisions.forEach((d,i)=>action(d,950,435+i*72,396,3,i,i===0))
  } else {
    label(decisions[choice],950,330,24,teal,true)
    label(["Retest required before sign-off.","Return the run to validation.","Record the exception for review."][choice],950,393,17)
    action("Restart walkthrough",950,610,240,0)
  }
  label("Simulation only. No deployment or ticket changes.",950,751,14,muted)
}

function render(page,choice=0) {
  onIsland=false
  if(native) {
    frame=figma.createFrame()
    frame.name=page===3?pages[page]+" / "+decisions[choice]:pages[page]
    frame.resize(1440,900)
    frame.x=page*1510
    frame.y=choice*960
    frame.fills=paint("#f1f5f9")
  } else {
    frame=document.querySelector("main")
    frame.replaceChildren()
    frame.style.background="#f1f5f9"
    frame.style.width="1440px"
    frame.style.height="900px"
    fit()
  }
  box("Header",0,0,1440,76,ink,0)
  ;[13,28,19].forEach((height,i)=>box("Mark",60+10*i,52-height,6,height,mint,3))
  link("Island",40,10,270,54,4)
  label("HEIMDALL  /  Map",103,25,21,white,true)
  pages.slice(0,3).forEach((name,i)=>{
    const x=360+i*225
    label(name,x,28,16,page===i?mint:white,page===i)
    if(page===i) box("Active",x,72,153,4,mint,0)
    link(name,x,13,192,50,i)
  })
  label("WELHIRE    /    DEMO DATA",1164,30,14,mint,true)
  label(pages[page],60,105,34,ink,true)
  label("WelHire    /    v4.2 compared with v4.1    /    Run 042",61,158,17,muted)
  label(page===3?"REVIEWED":"AWAITING HUMAN REVIEW",1140,127,15,teal,true)
  if(page===0) overview()
  else if(page===1) evidence()
  else review(page,choice)
  if(page===0) label("Time and precision use a historical demo benchmark. Coverage and regressions refer to run 042.",60,871,14,muted)
  return frame
}

function fit() {
  frame.style.transform="scale("+Math.min(innerWidth/1440,innerHeight/900)+")"
}

async function buildFrames() {
  for(const style of ["Regular","Bold"]) await figma.loadFontAsync({family:"Inter",style})
  const map = island()
  const frames=[render(0),render(1),render(2),render(3),render(3,1),render(3,2)]
  for(const {area,page,choice} of routes) {
    const target=page===4?map:frames[page+choice]
    if(area.parent.id===target.id) continue
    await area.createInteractionAsync({trigger:{type:"ON_CLICK"},actions:[{type:"NAVIGATE_TO",destinationId:target.id,transition:{type:"INSTANT"}}]})
  }
  figma.viewport.scrollAndZoomIntoView([map])
  figma.closePlugin("Created Release Island and six review frames")
}

if(native) buildFrames().catch(error=>figma.closePlugin(String(error)))
else {
  island()
  window.addEventListener("keydown",drive)
  window.addEventListener("resize",fit)
}
