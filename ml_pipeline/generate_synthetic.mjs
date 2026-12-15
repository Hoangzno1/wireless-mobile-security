// Offline build only. Node 18+, no packages or network. The application uses Python.
function build() {
  const out = {};
  let state = 24162036;
  const rand = n => {
    state = (Math.imul(1664525, state) + 1013904223) >>> 0;
    return Math.floor(state / 4294967296 * n);
  };
  const csv = (name, header, rows) => {
    out["data/datasets/" + name + ".csv"] = [header, ...rows.map(row => row.join(","))].join("\n");
  };
  const fields = ["authentication","encryption","pmf_status","wps_status"];
  const codes = [
    {"Open":0,"WEP":1,"WPA-Personal":2,"WPA-Enterprise":2.25,"WPA2-Personal":3,
     "WPA2-Enterprise":3.25,"WPA2/WPA3":4,"WPA3-Personal":5,"WPA3-Enterprise":5.25,
     "WPA/WPA2-Personal":2.5,"WPA/WPA2-Enterprise":2.75},
    {"None":0,"WEP":1,"TKIP":2,"TKIP/CCMP":2.25,"CCMP/AES":3,"GCMP":4,"GCMP-256":4.25},
    {"Disabled":0,"Unknown":1,"Capable":2,"Required":3},
    {"Enabled":0,"Unknown":1,"Disabled":2}
  ];
  const config = [], profiles = [];
  for (const [auth,authCode] of Object.entries(codes[0])) {
    const a = Math.floor(authCode);
    const ciphers = [
      ["None"],["WEP"],["TKIP","TKIP/CCMP","CCMP/AES"],
      ["TKIP","TKIP/CCMP","CCMP/AES","GCMP","GCMP-256"],
      ["CCMP/AES","GCMP"],["CCMP/AES","GCMP","GCMP-256"]
    ][a];
    for (const cipher of ciphers) {
      const c = Math.floor(codes[1][cipher]);
      const pmfs = a <= 2 || c <= 2 ? ["Disabled"] :
        a === 5 ? ["Required"] : a === 4 ? ["Capable"] : ["Disabled","Capable","Required"];
      const wpss = auth.endsWith("Enterprise") || a < 2 || a === 5 ?
        ["Disabled"] : ["Enabled","Disabled"];
      for (const pmf of [...pmfs,"Unknown"]) for (const wps of [...wpss,"Unknown"]) {
        const high = a < 3 || c < 3;
        const medium = pmf === "Disabled" || wps === "Enabled";
        const risk = high ? "High" : medium ? "Medium" :
          pmf === "Unknown" || wps === "Unknown" ? "Review" : "Low";
        // Hold out entire encoded authentication/cipher groups, including all missingness variants.
        const held = (auth === "WPA/WPA2-Enterprise" || a === 1 || (a === 3 && c === 4));
        const split = risk === "Review" ? "review" : held ? "test" : "train";
        const values = [auth,cipher,pmf,wps];
        config.push([...values,risk,split]);
        if (risk !== "Review") profiles.push({x:values.map((v,i)=>codes[i][v]),y:risk,held});
      }
    }
  }
  csv("ap_synthetic", [...fields,"risk","split"].join(","), config);
  const behaviors = [], observations = [];
  const scenarios = ["signal","channel","config","band","mixed"];
  for(let id=0;id<100;id++){
    const recipe = Math.floor(id/20);
    const held = recipe === 4;
    let signal = 35+rand(46), channel = [1,6,11][rand(3)], band=2, profile=0;
    const start = 3+rand(9);
    for(let step=0;step<=50;step++){
      // Two ten-transition interventions separated by normal observations.
      const event = (step>=start && step<start+10) || (step>=start+23 && step<start+33);
      const last = [signal,channel,band,profile];
      const action = event ? (recipe === 4 ? rand(4) : recipe) : -1;
      if(step){
        const background = rand(100)<9 ? rand(27)-13 : rand(9)-4;
        const jump = action===0 ? 8+rand(27) : action===1 ? 3+rand(13) : background;
        signal = Math.max(5,Math.min(99,signal + (jump>3 && signal>51 ? -jump : jump)));
        if (action===3 || rand(100)<2) band = band===2 ? 5 : 2;
        if (action===1 || last[2]!==band || rand(100)<6) {
          const options = (band===2 ? [1,6,11] : [36,44,48]).filter(x=>x!==channel);
          channel=options[rand(options.length)];
        }
        if (action===2 || rand(100)<2) profile=1-profile;
        const x = [Math.abs(signal-last[0]), +(channel!==last[1]), +(band!==last[2]), +(profile!==last[3])];
        observations.push({x,y:event?"Perturbed":"Baseline",held});
      }
      behaviors.push([id,step,signal,channel,band,profile,step?+event:"",held?"test":"train",scenarios[recipe]]);
    }
  }
  csv("ap_sequences","session,step,signal_percent,channel,band_ghz,profile,event,split,scenario",behaviors);

  // Deterministic CART with Gini impurity and a minimum leaf size.
  function fit(rows, labels, minLeaf, depth=0) {
    const counts = group => labels.map(k=>group.filter(r=>r.y===k).length);
    const cost = group => group.length-counts(group).reduce((s,n)=>s+n*n,0)/group.length;
    let best = cost(rows), split;
    if(best>0 && depth<6) for(let i=0;i<rows[0].x.length;i++){
      const levels = [...new Set(rows.map(r=>r.x[i]))].sort((a,b)=>a-b);
      for(let j=1;j<levels.length;j++){
        const t=(levels[j-1]+levels[j])/2;
        const l=rows.filter(r=>r.x[i]<=t), r=rows.filter(r=>r.x[i]>t);
        if(Math.min(l.length,r.length)<minLeaf) continue;
        const value=cost(l)+cost(r);
        if(value<best-1e-9){best=value;split={i,t,l,r};}
      }
    }
    if(!split){
      const ns=counts(rows);
      return {risk:labels[ns.indexOf(Math.max(...ns))]};
    }
    return {field:split.i,threshold:split.t,left:fit(split.l,labels,minLeaf,depth+1),
            right:fit(split.r,labels,minLeaf,depth+1)};
  }
  function train(rows,labels,minLeaf){
    const train=rows.filter(r=>!r.held), test=rows.filter(r=>r.held);
    const tree=fit(train,labels,minLeaf);
    const matrix=labels.map(()=>labels.map(()=>0));
    for(const {x,y} of test){
      let node=tree;
      while(node.field!==undefined) node=x[node.field]<=node.threshold?node.left:node.right;
      matrix[labels.indexOf(y)][labels.indexOf(node.risk)]++;
    }
    const f1=labels.map((_,i)=>2*matrix[i][i]/(matrix[i].reduce((a,b)=>a+b,0)+matrix.reduce((a,b)=>a+b[i],0)));
    return {labels,tree,matrix,train:train.length,test:test.length,macro_f1:f1.reduce((a,b)=>a+b,0)/labels.length};
  }
  const configModel = train(profiles,["High","Medium","Low"],1);
  const behaviorModel = train(observations,["Baseline","Perturbed"],12);
  const model = {version:"synthetic-cart-2",seed:24162036,config:{...configModel,codes,fields,
      profiles:config.length,review:config.length-profiles.length},behavior:behaviorModel};
  out["ai_engine/artifacts/synthetic.json"]=JSON.stringify(model,null,2);
  return out;
}
const {writeFileSync} = await import("node:fs");
for(const [path,content] of Object.entries(build())){
  writeFileSync(new URL("../"+path,import.meta.url), content+"\n", "utf8");
  console.log(path);
}
