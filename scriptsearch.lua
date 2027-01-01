local __ROSCRIPTS_MODULES={cache={}}do do local function __modImpl()












































































































































































































































































































































































































































































































































































































































































































































































































































local PROBED={
"writefile",
"readfile",
"appendfile",
"isfile",
"delfile",
"listfiles",
"makefolder",
"isfolder",
"delfolder",
"cloneref",
"gethui",
"getcustomasset",
"getgenv",
"getconnections",
"hookmetamethod",
"getnamecallmethod",
"identifyexecutor",
"setfpscap",
"setclipboard",
"loadstring",
"request",
}

local function index(container,key)
if type(container)~="table"and type(container)~="userdata"then
return nil
end

local ok,value=pcall(function()
return container[key]
end)

if ok and type(value)=="function"then
return value
end

return nil
end



local function liveGlobals()
return{
writefile=writefile,
readfile=readfile,
appendfile=appendfile,
isfile=isfile,
delfile=delfile,
listfiles=listfiles,
makefolder=makefolder,
isfolder=isfolder,
delfolder=delfolder,
cloneref=cloneref,
gethui=gethui,
getcustomasset=getcustomasset,
getgenv=getgenv,
getconnections=getconnections,
hookmetamethod=hookmetamethod,
getnamecallmethod=getnamecallmethod,
identifyexecutor=identifyexecutor,
setfpscap=setfpscap,
setclipboard=setclipboard,
loadstring=loadstring,




request=request or http_request or index(http,"request")or index(syn,"request")or index(fluxus,"request"),
}
end

local Capabilities={}
Capabilities.__index=Capabilities

function Capabilities.has(self,name)
return self.fns[name]~=nil
end

function Capabilities.get(self,name)
return self.fns[name]
end



function Capabilities.call(self,name,...)
local fn=self.fns[name]
if not fn then
return false,`capability "{name}" unavailable`
end

return pcall(fn,...)
end

function Capabilities.missing(self,names)
local absent={}
for _,name in names do
if not self.fns[name]then
table.insert(absent,name)
end
end

return absent
end

function Capabilities.names(self)
local present={}
for _,name in PROBED do
if self.fns[name]then
table.insert(present,name)
end
end

return present
end

local function probe(source)
local globals=source or liveGlobals()

local fns={}
for _,name in PROBED do
local value=globals[name]
if type(value)=="function"then
fns[name]=value
end
end



local env={}
local resolved=false
if fns.getgenv then
local ok,result=pcall(fns.getgenv)
if ok and type(result)=="table"then
env=result
resolved=true
end
end




if not resolved then



local shared=_G
if type(shared)=="table"then
env=shared
end
end

local executor="unknown"
local executorVersion=nil
if fns.identifyexecutor then
local ok,name,version=pcall(fns.identifyexecutor)
if ok and type(name)=="string"and#name>0 then
executor=name
end
if ok and type(version)=="string"and#version>0 then
executorVersion=version
end
end

local self=(setmetatable({
executor=executor,
executorVersion=executorVersion,
env=env,
fns=fns,
},Capabilities))

return(self)
end

return{
probe=probe,
probed=PROBED,

live=liveGlobals,
}end function __ROSCRIPTS_MODULES.a()local v=__ROSCRIPTS_MODULES.cache.a if not v then v={c=__modImpl()}__ROSCRIPTS_MODULES.cache.a=v end return v.c end end do local function __modImpl()






































local Listener={}
Listener.__index=Listener

function Listener.disconnect(self)
if not self.connected then
return
end
self.connected=false

local listeners=self.owner.listeners
local index=table.find(listeners,self)
if index then
table.remove(listeners,index)
end
end

local Signal={}
Signal.__index=Signal

local function attach(self,handler,once)
local listener=(setmetatable({
connected=true,
once=once,
handler=handler,
owner=self,
},Listener))

table.insert(self.listeners,listener)
return(listener)
end

function Signal.connect(self,handler)
return attach(self,handler,false)
end

function Signal.once(self,handler)
return attach(self,handler,true)
end

function Signal.fire(self,...)

local snapshot=table.clone(self.listeners)

for _,listener in snapshot do
if not listener.connected then
continue
end

if listener.once then
Listener.disconnect(listener)
end

local ok,err=pcall(listener.handler,...)
if not ok and self.onError then
self.onError(self.name,tostring(err))
end
end
end

function Signal.disconnectAll(self)
for _,listener in table.clone(self.listeners)do
listener.connected=false
end
table.clear(self.listeners)
end

function Signal.count(self)
return#self.listeners
end

local function new(name,onError)
local self=(setmetatable({
name=name or"signal",
onError=onError,
listeners={},
},Signal))

return(self)
end

return{
new=new,
}end function __ROSCRIPTS_MODULES.b()local v=__ROSCRIPTS_MODULES.cache.b if not v then v={c=__modImpl()}__ROSCRIPTS_MODULES.cache.b=v end return v.c end end do local function __modImpl()



















local Signal=__ROSCRIPTS_MODULES.b()























local ValueClass={}
ValueClass.__index=ValueClass

local ComputedClass={}
ComputedClass.__index=ComputedClass

local function isSource(candidate)
if type(candidate)~="table"then
return false
end

local class=getmetatable(candidate)
return class==ValueClass or class==ComputedClass
end

local function newSignal(scope,name)
return Signal.new(name,function(_,message)
scope:report(name,message)
end)
end

function ValueClass.get(self)
return self.current
end


function ValueClass.set(self,value)
local previous=self.current
if value==previous then
return
end

self.current=value
self.changed:fire(value,previous)
end

function ValueClass.update(self,transform)
ValueClass.set(self,transform(self.current))
end

function ComputedClass.get(self)
return self.current
end

local function value(scope,initial)
local self=(setmetatable({
changed=newSignal(scope,"value"),
current=initial,
},ValueClass))

scope:add("value",function()
self.changed:disconnectAll()
end)

return(self)
end









local function computed(scope,derive)
local self=(setmetatable({
changed=newSignal(scope,"computed"),
current=nil,
},ComputedClass))

local dependencies={}
local initialised=false

local function release()
for _,connection in dependencies do
connection:disconnect()
end
table.clear(dependencies)
end

local recompute

function recompute()
release()

local seen={}
local function use(source)
if not isSource(source)then
return source
end

if not seen[source]then
seen[source]=true
table.insert(dependencies,source.changed:connect(recompute))
end

return source:get()
end

local ok,result=pcall(derive,use)
if not ok then
scope:report("computed",tostring(result))
return
end

local previous=self.current
if initialised and result==previous then
return
end

initialised=true
self.current=result
self.changed:fire(result,previous)
end

recompute()

scope:add("computed",function()
release()
self.changed:disconnectAll()
end)

return(self)
end








local function bind(scope,target,property,source)
if type(source)=="function"then
source=computed(scope,source)
end

if not isSource(source)then
target[property]=source
return
end

target[property]=source:get()
scope:connection(source.changed:connect(function(current)
target[property]=current
end))
end











local function list(
scope,
items,
key,
render
)






local rows={}

local function reconcile(current)
local present={}

for index,item in current do
local id=key(item)
if present[id]then

scope:report("list",`duplicate key {tostring(id)}; later item skipped`)
continue
end
present[id]=true

local row=rows[id]
if row then
row.item:set(item)
row.index:set(index)
continue
end

local rowScope=scope:child(`row:{tostring(id)}`)
local newRow={
scope=rowScope,
item=value(rowScope,item),
index=value(rowScope,index),
}
rows[id]=newRow

local ok,err=pcall(render,newRow.item,newRow.index,rowScope)
if not ok then
scope:report("list",`row {tostring(id)} failed to render: {tostring(err)}`)
end
end

for id,row in rows do
if not present[id]then
rows[id]=nil
row.scope:destroy()
end
end
end

reconcile(items:get())
scope:connection(items.changed:connect(reconcile))
end

return{
value=value,
computed=computed,
bind=bind,
list=list,
isSource=isSource,
}end function __ROSCRIPTS_MODULES.c()local v=__ROSCRIPTS_MODULES.cache.c if not v then v={c=__modImpl()}__ROSCRIPTS_MODULES.cache.c=v end return v.c end end do local function __modImpl()




















local State=__ROSCRIPTS_MODULES.c()




local function new(scope)
local function create(className,properties)
local instance=Instance.new(className)
local parent=nil

if properties then
for key,value in properties do
if type(key)=="number"then
continue
elseif key=="Parent"then
parent=value
elseif key=="On"then
for event,handler in value do
scope:connection((instance)[event]:Connect(handler))
end
elseif type(value)=="function"or State.isSource(value)then
State.bind(scope,instance,key,value)
else
(instance)[key]=value
end
end


for _,child in ipairs(properties)do
child.Parent=instance
end
end


scope:instance(instance)

if parent then
instance.Parent=parent
end

return instance
end

return create
end

return{
new=new,
}end function __ROSCRIPTS_MODULES.d()local v=__ROSCRIPTS_MODULES.cache.d if not v then v={c=__modImpl()}__ROSCRIPTS_MODULES.cache.d=v end return v.c end end do local function __modImpl()














































local presets={


dialTick={
sound="rbxasset://sounds/clickfast.wav",
volume=0.24,
speed=1.7,
spread=0.06,
gap=0.035,
soft=0.45,
rise=0.18,
},

dialFine={
sound="rbxasset://sounds/clickfast.wav",
volume=0.15,
speed=2.2,
spread=0.05,
gap=0.025,
soft=0.4,
rise=0.12,
},

dialZoom={sound="rbxasset://sounds/switch.wav",volume=0.22,speed=1.35,spread=0.02,gap=0.2,soft=0,rise=0},



timerChimeLow={
sound="rbxasset://sounds/electronicpingshort.wav",
volume=0.22,
speed=0.8,
spread=0,
gap=0.3,
soft=0,
rise=0,
},
timerChimeHigh={
sound="rbxasset://sounds/electronicpingshort.wav",
volume=0.2,
speed=1.008,
spread=0,
gap=0.3,
soft=0,
rise=0,
},

dialEnd={sound="rbxasset://sounds/switch.wav",volume=0.4,speed=0.75,spread=0.03,gap=0.2,soft=0.4,rise=0.1},
}


local VOICES=3






local function pulse(_name)end

local function new(options)
local create=options.create
local clock=options.clock or os.clock
local random=options.random or function()
return math.random()
end

local folder=create("Folder",{Name="Sounds"})
local voices={}
local turn={}
local last={}

local function voicesFor(name,preset)
local existing=voices[name]
if existing then
return existing
end

local list={}
for _=1,VOICES do
table.insert(
list,
create("Sound",{
SoundId=preset.sound,
Volume=preset.volume,
Parent=folder,
})
)
end
voices[name]=list
turn[name]=0
return list
end

local function play(name,intensity)
local preset=presets[name]
if not preset then
return
end
local strength=math.clamp(intensity or 1,0,1)

local now=clock()
if last[name]and now-last[name]<preset.gap then
return
end
last[name]=now

local list=voicesFor(name,preset)
turn[name]=turn[name]%#list+1
local sound=list[turn[name] ]
sound.Volume=preset.volume*(1-preset.soft*(1-strength))
sound.PlaybackSpeed=preset.speed+preset.rise*strength+(random()*2-1)*preset.spread
sound.TimePosition=0
sound:Play()

pulse(name)
end

return{
play=play,
folder=folder,
presets=presets,
}
end

return{
new=new,
presets=presets,
}end function __ROSCRIPTS_MODULES.e()local v=__ROSCRIPTS_MODULES.cache.e if not v then v={c=__modImpl()}__ROSCRIPTS_MODULES.cache.e=v end return v.c end end do local function __modImpl()


































local REST_DISTANCE=0.01

local function new(position)
return{position=position,velocity=0,target=position}
end


local function step(spring,preset,dt)
local omega=2*math.pi/preset.response
local damping=math.clamp(preset.damping or 1,0.1,1)
local offset=spring.position-spring.target
local velocity=spring.velocity

if damping>=0.999 then
local carry=velocity+omega*offset
local decay=math.exp(-omega*dt)
spring.position=spring.target+(offset+carry*dt)*decay
spring.velocity=(velocity-carry*omega*dt)*decay
return
end

local decayRate=damping*omega
local ringing=omega*math.sqrt(1-damping*damping)
local decay=math.exp(-decayRate*dt)
local cosine,sine=math.cos(ringing*dt),math.sin(ringing*dt)
spring.position=spring.target+decay*(offset*cosine+(velocity+decayRate*offset)/ringing*sine)
spring.velocity=decay*(velocity*cosine-(omega*omega*offset+decayRate*velocity)/ringing*sine)
end

local function resting(spring,precision)
local within=precision or REST_DISTANCE
return math.abs(spring.position-spring.target)<within and math.abs(spring.velocity)<within
end





















local function animate(view,name,preset,initial,apply,precision)
local spring=new(initial)
local moving=false
local current=preset

view:onRender(name,function(dt)
step(spring,current,dt)
if resting(spring,precision)then
spring.position=spring.target
spring.velocity=0
moving=false
end
apply(spring.position)
end,{
gate=function()
return moving
end,
})

apply(initial)

return{
set=function(target,override)
current=override or preset
if target==spring.target and not moving then
return
end
spring.target=target
moving=true
end,
snap=function(value)
spring.position=value
spring.target=value
spring.velocity=0
moving=false
apply(value)
end,
get=function()
return spring.position
end,
target=function()
return spring.target
end,
}
end

return{
new=new,
step=step,
resting=resting,
animate=animate,
}end function __ROSCRIPTS_MODULES.f()local v=__ROSCRIPTS_MODULES.cache.f if not v then v={c=__modImpl()}__ROSCRIPTS_MODULES.cache.f=v end return v.c end end do local function __modImpl()














local Spring=__ROSCRIPTS_MODULES.f()


















local springs={




cardOpen={response=0.36,damping=0.86},


cardClose={response=0.32},

capsule={response=0.32,damping=0.9},

level={response=0.3},
}








local presets={

navSelect={duration=0.4,style="Exponential",direction="Out"},

navHover={duration=0.15,style="Quad",direction="Out"},

sheenTurn={duration=0.8,style="Quint",direction="Out"},

pillHover={duration=0.15,style="Quad",direction="Out"},

barToggle={duration=0.7,style="Exponential",direction="InOut"},

barIntro={duration=0.9,style="Exponential",direction="Out"},
introFade={duration=0.5,style="Quint",direction="Out"},


introShimmer={duration=0.8,style="Quart",direction="Out"},
introSettle={duration=0.6,style="Quint",direction="Out"},

panelMorph={duration=0.55,style="Exponential",direction="Out"},

panelSwipe={duration=0.6,style="Quart",direction="InOut"},

panelResize={duration=0.45,style="Exponential",direction="Out"},

contentIn={duration=0.3,style="Quint",direction="Out"},
contentOut={duration=0.15,style="Quad",direction="Out"},

promptRise={duration=0.45,style="Quint",direction="Out"},

rowHover={duration=0.15,style="Quad",direction="Out"},

skeletonSweep={duration=1.2,style="Sine",direction="InOut",repeats=-1},

scrollHint={duration=0.9,style="Sine",direction="InOut",repeats=-1,reverses=true},
scrollEdge={duration=0.25,style="Quad",direction="Out"},

scrollNudge={duration=0.5,style="Quint",direction="Out"},


dialSettle={duration=0.35,style="Quint",direction="Out"},


dialGlide={duration=1,style="Quart",direction="Out"},

dialZoom={duration=0.3,style="Quint",direction="Out"},

dialTickGlow={duration=0.35,style="Quad",direction="Out"},

dialRestFlash={duration=0.28,style="Quad",direction="Out"},
dialRestGlow={duration=0.8,style="Quad",direction="Out"},

tileToggle={duration=0.25,style="Quad",direction="Out"},

chipSelect={duration=0.2,style="Quad",direction="Out"},




cardContentIn={duration=0.12,style="Cubic",direction="Out"},
cardContentOut={duration=0.06,style="Quad",direction="Out"},

glyphSwap={duration=0.18,style="Quad",direction="Out"},

itemIn={duration=0.22,style="Cubic",direction="Out"},
itemOut={duration=0.12,style="Quad",direction="Out"},

spinner={duration=0.8,style="Linear",direction="In",repeats=-1},
}

local function defaultMakeInfo(preset,delay)
return TweenInfo.new(
preset.duration,
(Enum.EasingStyle)[preset.style],
(Enum.EasingDirection)[preset.direction],
preset.repeats or 0,
preset.reverses==true,
delay
)
end

local function new(options)
local tweenService=options.tweenService
local makeInfo=options.makeInfo or defaultMakeInfo
local scope=options.scope

local active={}

scope:add("motion",function()
for tween in active do
pcall(function()
tween:Cancel()
end)
end
table.clear(active)
end)










local function play(instance,preset,properties,delay,duration)
local chosen=presets[preset]
if chosen and duration then
chosen={
duration=duration,
style=chosen.style,
direction=chosen.direction,
repeats=chosen.repeats,
reverses=chosen.reverses,
}
end
if not chosen then
scope:report("motion",`unknown preset "{preset}"`)
end

local ok,tween=pcall(function()
if not chosen then
error("no preset")
end
return tweenService:Create(instance,makeInfo(chosen,delay or 0),properties)
end)

if not ok then
if chosen then
scope:report("motion",tostring(tween))
end
for property,value in properties do
pcall(function()
(instance)[property]=value
end)
end
return nil
end

active[tween]=true
tween.Completed:Connect(function()
active[tween]=nil
end)
tween:Play()

return tween
end

return{
play=play,
presets=presets,
}
end

return{
new=new,
presets=presets,
springs=springs,
}end function __ROSCRIPTS_MODULES.g()local v=__ROSCRIPTS_MODULES.cache.g if not v then v={c=__modImpl()}__ROSCRIPTS_MODULES.cache.g=v end return v.c end end do local function __modImpl()












local Create=__ROSCRIPTS_MODULES.d()
local Feedback=__ROSCRIPTS_MODULES.e()
local Motion=__ROSCRIPTS_MODULES.g()


























local function within(context,scope)
return{
scope=scope,
create=Create.new(scope),
motion=context.motion,
feedback=context.feedback,
features=context.features,
settings=context.settings,
input=context.input,
scheduler=context.scheduler,
}
end


local function child(context,name)
return within(context,context.scope:child(name))
end

return{
child=child,
within=within,
}end function __ROSCRIPTS_MODULES.h()local v=__ROSCRIPTS_MODULES.cache.h if not v then v={c=__modImpl()}__ROSCRIPTS_MODULES.cache.h=v end return v.c end end do local function __modImpl()






























local Motion=__ROSCRIPTS_MODULES.g()















local PROPERTIES={
GuiObject={"BackgroundTransparency"},
TextLabel={"TextTransparency"},
TextButton={"TextTransparency"},
TextBox={"TextTransparency"},
ImageLabel={"ImageTransparency"},
ImageButton={"ImageTransparency"},
ScrollingFrame={"ScrollBarImageTransparency"},
UIStroke={"Transparency"},
UIShadow={"Transparency"},
}



local designed=setmetatable({},{__mode="k"})

local function designedValues(instance)
local known=designed[instance]
if known then
return known
end

local values={}
local any=false
for class,properties in PROPERTIES do
if instance:IsA(class)then
for _,property in properties do
values[property]=instance[property]
any=true
end
end
end

if not any then
return nil
end

designed[instance]=values
return values
end



local function level(value,amount)
if amount>=1 then
return value
elseif amount<=0 then
return 1
end
return 1-(1-value)*amount
end

local Group={}
Group.__index=Group









local memberships=setmetatable({},{__mode="k"})

local function join(instance,group)
local groups=memberships[instance]
if not groups then
groups={}
memberships[instance]=groups
end
groups[group]=true
end

local function leave(instance,group)
local groups=memberships[instance]
if groups then
groups[group]=nil
end
end


local function combined(instance)
local amount=1
local groups=memberships[instance]
if groups then
for group in groups do
amount*=group.amount
end
end
return amount
end

local function apply(instance,values)
local amount=combined(instance)
for property,value in values do
instance[property]=level(value,amount)
end
end

function Group.set(self,shown)
self.amount=if shown then 1 else 0
for instance,values in self.targets do
apply(instance,values)
end
end

function Group.mix(self,amount)
self.amount=math.clamp(amount,0,1)
for instance,values in self.targets do
apply(instance,values)
end
end

function Group.to(self,shown,preset,delay)
self.amount=if shown then 1 else 0
for instance,values in self.targets do
local amount=combined(instance)
local goal={}
for property,value in values do
goal[property]=level(value,amount)
end
self.motion.play(instance,preset,goal,delay)
end
end

function Group.cascade(self,units,preset,delay,step,steps)
self.amount=1

local position={}
for index,unit in units do
position[unit]=index
end
local cap=steps or math.huge

for instance,values in self.targets do

local place=nil
local current=instance
while current do
place=position[current]
if place then
break
end
current=current.Parent
end

local amount=combined(instance)
local goal={}
for property,value in values do
goal[property]=level(value,amount)
end
self.motion.play(instance,preset,goal,delay+(math.min(place or 1,cap)-1)*step)
end
end

local function capture(motion,root,skip,scope)
local skipped={}
if skip then
for _,instance in skip do
skipped[instance]=true
end
end

local self=(setmetatable({targets={},motion=motion,amount=1},Group))

local function walk(instance)
if skipped[instance]then
return
end
local values=designedValues(instance)
if values then
self.targets[instance]=values
join(instance,self)
end
for _,child in instance:GetChildren()do
walk(child)
end
end

walk(root)

if scope then
local function isSkipped(instance)
local current=instance
while current and current~=root do
if skipped[current]then
return true
end
current=current.Parent
end
return false
end

scope:connection(root.DescendantAdded:Connect(function(instance)
if isSkipped(instance)then
return
end
local values=designedValues(instance)
if values then
self.targets[instance]=values
join(instance,self)



if self.amount<1 then
apply(instance,values)
end
end
end))

scope:connection(root.DescendantRemoving:Connect(function(instance)
self.targets[instance]=nil
leave(instance,self)
end))
end

return(self)
end

return{
capture=capture,
}end function __ROSCRIPTS_MODULES.i()local v=__ROSCRIPTS_MODULES.cache.i if not v then v={c=__modImpl()}__ROSCRIPTS_MODULES.cache.i=v end return v.c end end do local function __modImpl()









local ESCAPES={
['"']='\\"',
["\\"]="\\\\",
["\b"]="\\b",
["\f"]="\\f",
["\n"]="\\n",
["\r"]="\\r",
["\t"]="\\t",
}

local UNESCAPES={
['"']='"',
["\\"]="\\",
["/"]="/",
b="\b",
f="\f",
n="\n",
r="\r",
t="\t",
}

local function encodeString(value)
local escaped=string.gsub(value,'[%c"\\]',function(character)
local mapped=ESCAPES[character]
if mapped then
return mapped
end
return string.format("\\u%04x",string.byte(character))
end)

return`"{escaped}"`
end

local function isArray(value)
local count=0
for key in value do
if type(key)~="number"then
return false
end
count+=1
end

return count==#value
end

local encodeValue

local function encodeTable(value,depth)
if next(value)==nil then


return"{}"
end

local parts={}

if isArray(value)then
for _,entry in ipairs(value)do
table.insert(parts,encodeValue(entry,depth+1))
end
return`[{table.concat(parts,",")}]`
end



local keys={}
for key in value do
table.insert(keys,tostring(key))
end
table.sort(keys)

for _,key in keys do
local entry=value[key]
if entry==nil then
continue
end
table.insert(parts,`{encodeString(key)}:{encodeValue(entry,depth+1)}`)
end

return`\{{table.concat(parts,",")}\}`
end

function encodeValue(value,depth)
if depth>32 then
error("json: value nested too deeply")
end

local kind=type(value)
if value==nil then
return"null"
elseif kind=="boolean"then
return tostring(value)
elseif kind=="number"then
if value~=value or value==math.huge or value==-math.huge then


error("json: cannot encode a non-finite number")
end
if value%1==0 and math.abs(value)<9007199254740992 then
return string.format("%d",value)
end
return string.format("%.14g",value)
elseif kind=="string"then
return encodeString(value)
elseif kind=="table"then
return encodeTable(value,depth)
end

error(`json: cannot encode a {kind}`)
end

local function encode(value)
local ok,result=pcall(encodeValue,value,0)
return ok,result
end



local parseValue

local function fail(cursor,message)
error(`json: {message} at position {cursor.position}`,0)
end

local function skipWhitespace(cursor)
local _,finish=string.find(cursor.text,"^[ \t\r\n]*",cursor.position)
if finish then
cursor.position=finish+1
end
end

local function expect(cursor,character)
if string.sub(cursor.text,cursor.position,cursor.position)~=character then
fail(cursor,`expected {character}`)
end
cursor.position+=1
end

local function parseString(cursor)
expect(cursor,'"')

local parts={}
while true do
local character=string.sub(cursor.text,cursor.position,cursor.position)
if character==""then
fail(cursor,"unterminated string")
elseif character=='"'then
cursor.position+=1
break
elseif character=="\\"then
cursor.position+=1
local escape=string.sub(cursor.text,cursor.position,cursor.position)
cursor.position+=1

if escape=="u"then
local hex=string.sub(cursor.text,cursor.position,cursor.position+3)
local codepoint=tonumber(hex,16)
if not codepoint then
fail(cursor,"malformed unicode escape")
end
cursor.position+=4
table.insert(parts,utf8.char(codepoint))
else
local mapped=UNESCAPES[escape]
if not mapped then
fail(cursor,`unknown escape \\{escape}`)
end
table.insert(parts,mapped)
end
else
table.insert(parts,character)
cursor.position+=1
end
end

return table.concat(parts)
end

local function parseNumber(cursor)
local text=string.match(cursor.text,"^%-?%d+%.?%d*[eE]?[%+%-]?%d*",cursor.position)
if not text or text==""then
fail(cursor,"malformed number")
end

local value=tonumber(text)
if not value then
fail(cursor,"malformed number")
end

cursor.position+=#(text)
return value
end

local function parseArray(cursor)
expect(cursor,"[")
local result={}

skipWhitespace(cursor)
if string.sub(cursor.text,cursor.position,cursor.position)=="]"then
cursor.position+=1
return result
end

while true do
table.insert(result,parseValue(cursor))
skipWhitespace(cursor)

local character=string.sub(cursor.text,cursor.position,cursor.position)
cursor.position+=1

if character=="]"then
break
elseif character~=","then
fail(cursor,"expected , or ] in array")
end
end

return result
end

local function parseObject(cursor)
expect(cursor,"{")
local result={}

skipWhitespace(cursor)
if string.sub(cursor.text,cursor.position,cursor.position)=="}"then
cursor.position+=1
return result
end

while true do
skipWhitespace(cursor)
local key=parseString(cursor)
skipWhitespace(cursor)
expect(cursor,":")
result[key]=parseValue(cursor)
skipWhitespace(cursor)

local character=string.sub(cursor.text,cursor.position,cursor.position)
cursor.position+=1

if character=="}"then
break
elseif character~=","then
fail(cursor,"expected , or } in object")
end
end

return result
end

function parseValue(cursor)
skipWhitespace(cursor)
local character=string.sub(cursor.text,cursor.position,cursor.position)

if character=="{"then
return parseObject(cursor)
elseif character=="["then
return parseArray(cursor)
elseif character=='"'then
return parseString(cursor)
elseif character=="t"and string.sub(cursor.text,cursor.position,cursor.position+3)=="true"then
cursor.position+=4
return true
elseif character=="f"and string.sub(cursor.text,cursor.position,cursor.position+4)=="false"then
cursor.position+=5
return false
elseif character=="n"and string.sub(cursor.text,cursor.position,cursor.position+3)=="null"then
cursor.position+=4
return nil
elseif character=="-"or string.match(character,"%d")then
return parseNumber(cursor)
end

fail(cursor,if character==""then"unexpected end of input"else`unexpected character {character}`)
return nil
end

local function decode(text)
if type(text)~="string"then
return false,"json: expected a string"
end

local cursor={text=text,position=1}
local ok,result=pcall(parseValue,cursor)
if not ok then
return false,result
end

skipWhitespace(cursor)
if cursor.position<=#text then
return false,`json: trailing content at position {cursor.position}`
end

return true,result
end

return{
encode=encode,
decode=decode,
}end function __ROSCRIPTS_MODULES.j()local v=__ROSCRIPTS_MODULES.cache.j if not v then v={c=__modImpl()}__ROSCRIPTS_MODULES.cache.j=v end return v.c end end do local function __modImpl()





































local RANK={
trace=10,
debug=20,
info=30,
warn=40,
error=50,
}
















local Logger={}
Logger.__index=Logger

local function format(message,...)
if select("#",...)==0 then
return message
end

local ok,formatted=pcall(string.format,message,...)
if ok then
return formatted
end


local parts={message}
for index=1,select("#",...)do
table.insert(parts,tostring((select(index,...))))
end
return table.concat(parts," ")
end

local function write(self,level,message,...)
local shared=self.shared
if RANK[level]<shared.level then
return
end

local entry={
at=shared.clock(),
level=level,
source=self.source,
message=format(message,...),
}

table.insert(shared.entries,entry)
if#shared.entries>shared.capacity then
table.remove(shared.entries,1)
end

if shared.sink then
pcall(shared.sink,entry)
end
end

function Logger.child(self,name)
local child=(setmetatable({
source=if self.source==""then name else`{self.source}.{name}`,
shared=self.shared,
},Logger))

return(child)
end

function Logger.trace(self,message,...)
write(self,"trace",message,...)
end

function Logger.debug(self,message,...)
write(self,"debug",message,...)
end

function Logger.info(self,message,...)
write(self,"info",message,...)
end

function Logger.warn(self,message,...)
write(self,"warn",message,...)
end

function Logger.error(self,message,...)
write(self,"error",message,...)
end

function Logger.setLevel(self,level)
self.shared.level=RANK[level]or RANK.warn
end

function Logger.history(self)
return table.clone(self.shared.entries)
end

local function new(options)
local settings=options or{}

local shared={
level=RANK[settings.level or"warn"]or RANK.warn,
capacity=settings.capacity or 200,
sink=settings.sink,
clock=settings.clock or os.clock,
entries={},
}

local self=(setmetatable({source="",shared=shared},Logger))
return(self)
end

return{
new=new,
levels=RANK,
}end function __ROSCRIPTS_MODULES.k()local v=__ROSCRIPTS_MODULES.cache.k if not v then v={c=__modImpl()}__ROSCRIPTS_MODULES.cache.k=v end return v.c end end do local function __modImpl()










local Json=__ROSCRIPTS_MODULES.j()


























local FileSystem={}
FileSystem.__index=FileSystem

local function resolve(self,path)
return`{self.root}/{path}`
end


local function folderChain(path)
local segments=string.split(path,"/")
table.remove(segments)

local chain={}
local accumulated=nil
for _,segment in segments do
if segment==""then
continue
end
accumulated=if accumulated then`{accumulated}/{segment}`else segment
table.insert(chain,accumulated)
end

return chain
end

function FileSystem.persistent(self)
return self.volatile==nil
end

function FileSystem.ensure(self,folder)
if self.volatile then
return true
end

local target=if folder then resolve(self,folder)else self.root
local chain=folderChain(`{target}/placeholder`)

for _,path in chain do
local known,present=self.capabilities:call("isfolder",path)
if known and present then
continue
end

local created=self.capabilities:call("makefolder",path)
if not created then
self.logger:warn(`could not create folder %s`,path)
return false
end
end

return true
end

function FileSystem.exists(self,path)
local volatile=self.volatile
if volatile then
return volatile[path]~=nil
end

local full=resolve(self,path)

local known,present=self.capabilities:call("isfile",full)
if known then
return present==true
end


local readable=self.capabilities:call("readfile",full)
return readable
end

function FileSystem.read(self,path)
local volatile=self.volatile
if volatile then
local contents=volatile[path]
if contents==nil then
return false,`no such file: {path}`
end
return true,contents
end

if not FileSystem.exists(self,path)then
return false,`no such file: {path}`
end

local ok,contents=self.capabilities:call("readfile",resolve(self,path))
if not ok then
return false,tostring(contents)
end
if type(contents)~="string"then
return false,"readfile returned a non-string"
end

return true,contents
end

function FileSystem.write(self,path,contents)
local volatile=self.volatile
if volatile then
volatile[path]=contents
return true,nil
end

local chain=folderChain(path)
if#chain>0 then
FileSystem.ensure(self,chain[#chain])
end

local ok,err=self.capabilities:call("writefile",resolve(self,path),contents)
if not ok then
self.logger:warn(`could not write %s: %s`,path,tostring(err))
return false,tostring(err)
end

return true,nil
end

function FileSystem.delete(self,path)
local volatile=self.volatile
if volatile then
volatile[path]=nil
return true
end

local ok=self.capabilities:call("delfile",resolve(self,path))
return ok
end

function FileSystem.readJson(self,path)
local ok,contents=FileSystem.read(self,path)
if not ok then
return false,contents
end

local decoded,value=Json.decode(contents)
if not decoded then



self.logger:warn(`%s is not valid JSON: %s`,path,tostring(value))
return false,value
end

return true,value
end

function FileSystem.writeJson(self,path,value)
local encoded,text=Json.encode(value)
if not encoded then
self.logger:warn(`could not encode %s: %s`,path,tostring(text))
return false,text
end

return FileSystem.write(self,path,text)
end

local function new(options)
local logger=options.logger
if not logger then
logger=__ROSCRIPTS_MODULES.k().new():child("filesystem")
end

local capabilities=options.capabilities
local usable=capabilities:has("writefile")and capabilities:has("readfile")

local self=(setmetatable({
root=options.root,
capabilities=capabilities,
logger=logger,
volatile=if usable then nil else{},
},FileSystem))

if not usable then
logger:warn("executor has no usable filesystem; settings will not persist beyond this session")
else
FileSystem.ensure(self)
end

return(self)
end

return{
new=new,
}end function __ROSCRIPTS_MODULES.l()local v=__ROSCRIPTS_MODULES.cache.l if not v then v={c=__modImpl()}__ROSCRIPTS_MODULES.cache.l=v end return v.c end end do local function __modImpl()













local DESIGN_WIDTH=550

local SIDE_MARGIN=16

local TOP_MARGIN=12

local MIN_HEIGHT=120


local function width(viewportWidth)
return math.floor(math.clamp(viewportWidth-SIDE_MARGIN*2,0,DESIGN_WIDTH))
end



local function room(viewportHeight,topInset,gap)
return math.floor(math.max(MIN_HEIGHT,viewportHeight-topInset-TOP_MARGIN-gap))
end





local function panel(wanted,minimum,available)
local shown=math.min(wanted,available)
local laidOut=math.max(shown,math.min(minimum,wanted))
return shown,laidOut
end





local function clearance(radius,inset)
if inset>=radius then
return 0
end
local across=radius-inset
return math.ceil(radius-math.sqrt(radius*radius-across*across))
end

return{
designWidth=DESIGN_WIDTH,
width=width,
room=room,
panel=panel,
clearance=clearance,
}end function __ROSCRIPTS_MODULES.m()local v=__ROSCRIPTS_MODULES.cache.m if not v then v={c=__modImpl()}__ROSCRIPTS_MODULES.cache.m=v end return v.c end end do local function __modImpl()













local SENTINEL="__rsSearchOriginals"

























local Hooks={}
Hooks.__index=Hooks






function Hooks.install(self,name,container,key,factory)
if self.active[name]then
return true
end

local original=self.originals[name]
if original==nil then
original=container[key]
if type(original)~="function"then


self.logger:warn(`no function to hook at %s; skipping`,name)
return false
end
self.originals[name]=original
end

local built,replacement=pcall(factory,original)
if not built or type(replacement)~="function"then
self.logger:error(`could not build the %s hook: %s`,name,tostring(replacement))
return false
end

local ok,err=pcall(function()
container[key]=replacement
end)

if not ok then
self.logger:error(`could not install the %s hook: %s`,name,tostring(err))
return false
end

self.active[name]={container=container,key=key}
return true
end

function Hooks.uninstall(self,name)
local installed=self.active[name]
if not installed then
return
end

self.active[name]=nil

local original=self.originals[name]
pcall(function()
installed.container[installed.key]=original
end)
end

function Hooks.uninstallAll(self)
for name in table.clone(self.active)do
Hooks.uninstall(self,name)
end
end

function Hooks.installed(self,name)
return self.active[name]~=nil
end

local function new(options)
local logger=options.logger
if not logger then
logger=__ROSCRIPTS_MODULES.k().new():child("hooks")
end

local environment=options.environment
local originals=environment[SENTINEL]
if type(originals)~="table"then
originals={}
environment[SENTINEL]=originals
end

local self=(setmetatable({
environment=environment,
logger=logger,
originals=originals,
active={},
},Hooks))

return(self)
end

return{
new=new,
sentinel=SENTINEL,
}end function __ROSCRIPTS_MODULES.n()local v=__ROSCRIPTS_MODULES.cache.n if not v then v={c=__modImpl()}__ROSCRIPTS_MODULES.cache.n=v end return v.c end end do local function __modImpl()


















local Signal=__ROSCRIPTS_MODULES.b()
























































































local Registry={}
Registry.__index=Registry

local function setStatus(self,entry,status)
if entry.status==status then
return
end

entry.status=status
self.changed:fire(entry.feature.id,status)
end

function Registry.register(self,feature)
if self.entries[feature.id]then
self.logger:warn(`feature "%s" registered twice; keeping the first`,feature.id)
return false
end

local entry={
feature=feature,
status="stopped",
reason=nil,
scope=nil,
commands={},
enabledSetting=nil,
}

self.entries[feature.id]=entry
table.insert(self.order,feature.id)

if feature.settings then
self.settings:defineMany(feature.settings)
end

local missing=self.capabilities:missing(feature.capabilities or{})
if#missing>0 then
entry.reason=`this executor does not provide {table.concat(missing,", ")}`
setStatus(self,entry,"unavailable")
self.logger:info(`feature "%s" is unavailable: %s`,feature.id,entry.reason)
end

if feature.toggleable~=false then
local id=`{feature.id}.enabled`
entry.enabledSetting=id

self.settings:define({
id=id,
label=feature.name,
description=feature.description,
category=feature.category,
kind="boolean",
default=feature.defaultEnabled~=false,
})
end

return true
end

local function buildContext(self,entry,scope)
return{
id=entry.feature.id,
scope=scope,
log=self.logger:child(entry.feature.id),
settings=self.settings,

scheduler=self.scheduler:scoped(scope),
services=self.services,
capabilities=self.capabilities,
filesystem=self.filesystem,
hooks=self.hooks,
events=self.events,
clock=self.clock,
invoke=function(path,...)
return Registry.invoke(self,path,...)
end,
}
end

function Registry.start(self,id)
local entry=self.entries[id]
if not entry then
return false
end
if entry.status=="running"or entry.status=="unavailable"then
return entry.status=="running"
end

local scope=self.scope:child(id)
local context=buildContext(self,entry,scope)

local ok,result=pcall(entry.feature.start,context)
if not ok then


scope:destroy()
entry.reason=tostring(result)
self.logger:error(`feature "%s" failed to start: %s`,id,entry.reason)
return false
end

entry.scope=scope
entry.commands=if type(result)=="table"then result else{}
entry.reason=nil
setStatus(self,entry,"running")

return true
end

function Registry.stop(self,id)
local entry=self.entries[id]
if not entry or entry.status~="running"then
return
end

if entry.feature.stop then
local ok,err=pcall(entry.feature.stop)
if not ok then
self.logger:warn(`feature "%s" errored while stopping: %s`,id,tostring(err))
end
end

if entry.scope then
entry.scope:destroy()
entry.scope=nil
end

entry.commands={}
setStatus(self,entry,"stopped")
end







function Registry.startAll(self)
for _,id in self.order do
local entry=self.entries[id]
if entry.status=="unavailable"then
continue
end

local settingId=entry.enabledSetting
if not settingId then
Registry.start(self,id)
continue
end

local connection=self.settings:observe(settingId,function(enabled)
if enabled then
Registry.start(self,id)
else
Registry.stop(self,id)
end
end)

self.scope:connection(connection)
end
end

function Registry.stopAll(self)
for index=#self.order,1,-1 do
Registry.stop(self,self.order[index])
end
end

function Registry.status(self,id)
local entry=self.entries[id]
return if entry then entry.status else nil
end

function Registry.reason(self,id)
local entry=self.entries[id]
return if entry then entry.reason else nil
end

function Registry.list(self)
local features={}
for _,id in self.order do
table.insert(features,self.entries[id].feature)
end

return features
end

function Registry.commands(self)
local surface={}
for _,id in self.order do
surface[id]=self.entries[id].commands
end

return surface
end







function Registry.invoke(self,path,...)
local featureId,commandName=string.match(path,"^([^%.]+)%.(.+)$")
if not featureId then
return false,`expected "feature.command", got "{path}"`
end

local entry=self.entries[featureId]
if not entry then
return false,`unknown feature "{featureId}"`
end
if entry.status~="running"then
return false,`feature "{featureId}" is {entry.status}{if entry.reason then`: {entry.reason}`else""}`
end

local command=entry.commands[commandName]
if type(command)~="function"then
return false,`unknown command "{path}"`
end

return pcall(command,...)
end

local function new(options)
local logger=options.logger
if not logger then
logger=__ROSCRIPTS_MODULES.k().new():child("registry")
end

local self=(setmetatable({
changed=Signal.new("registry.changed",function(_,message)
logger:warn(`registry listener failed: %s`,message)
end),
scope=options.scope,
settings=options.settings,
scheduler=options.scheduler,
capabilities=options.capabilities,
filesystem=options.filesystem,
hooks=options.hooks,
services=options.services,
logger=logger,
events=options.events or Signal.new("events"),
clock=options.clock or os.clock,
entries={},
order={},
},Registry))

return(self)
end

return{
new=new,
}end function __ROSCRIPTS_MODULES.o()local v=__ROSCRIPTS_MODULES.cache.o if not v then v={c=__modImpl()}__ROSCRIPTS_MODULES.cache.o=v end return v.c end end do local function __modImpl()






















































local FAILURE_LIMIT=5























local Task={}
Task.__index=Task

function Task.pause(self)
self.paused=true
end

function Task.resume(self)
self.paused=false

self.failures=0
self.suspendedFlag=false
end

function Task.cancel(self)
self.cancelled=true
end

function Task.suspended(self)
return self.suspendedFlag
end

local Scheduler={}
Scheduler.__index=Scheduler

local function runTask(self,item,delta)
if item.gate then
local allowed,gateResult=pcall(item.gate)
if not allowed or not gateResult then
return
end
end

local ok,err=pcall(item.callback,delta)
if ok then
item.failures=0
return
end

item.failures+=1
if item.failures>=FAILURE_LIMIT then
item.suspendedFlag=true
item.paused=true
self.logger:error(`task "%s" suspended after %d consecutive failures: %s`,item.name,item.failures,tostring(err))
else
self.logger:warn(`task "%s" failed: %s`,item.name,tostring(err))
end
end



local function drive(self,list,delta,useInterval)
local index=1
while index<=#list do
local item=list[index]

if item.cancelled then
table.remove(list,index)
continue
end

if not item.paused then
if useInterval then
item.elapsed+=delta
if item.elapsed>=item.interval then


item.elapsed=0
runTask(self,item,delta)
end
else
runTask(self,item,delta)
end
end

index+=1
end
end

function Scheduler.step(self,delta)
drive(self,self.intervalTasks,delta,true)
end

function Scheduler.renderStep(self,delta)
drive(self,self.renderTasks,delta,false)
end

local function addTask(list,name,interval,callback,options)
local item=(setmetatable({
name=name,
interval=interval,
elapsed=0,
callback=callback,
gate=if options then options.gate else nil,
paused=false,
cancelled=false,
suspendedFlag=false,
failures=0,
},Task))

table.insert(list,item)
return(item)
end

function Scheduler.every(self,name,interval,callback,options)
return addTask(self.intervalTasks,name,interval,callback,options)
end

function Scheduler.onRender(self,name,callback,options)
return addTask(self.renderTasks,name,0,callback,options)
end

local function bind(driver,handler)
if not driver then
return nil
end

local target=driver
local connect=target.Connect or target.connect
if type(connect)~="function"then
return nil
end

return connect(target,handler)
end

function Scheduler.start(self)
if self.running then
return
end
self.running=true

local heartbeat=bind(self.heartbeat,function(delta)
Scheduler.step(self,delta)
end)
if heartbeat then
table.insert(self.connections,heartbeat)
end

local render=bind(self.render,function(delta)
Scheduler.renderStep(self,delta)
end)
if render then
table.insert(self.connections,render)
end
end

function Scheduler.stop(self)
if not self.running then
return
end
self.running=false

for _,connection in self.connections do
local disconnect=connection.Disconnect or connection.disconnect
if type(disconnect)=="function"then
pcall(disconnect,connection)
end
end

table.clear(self.connections)
end



function Scheduler.count(self)
local live=0
for _,list in{self.intervalTasks,self.renderTasks}do
for _,item in list do
if not item.cancelled then
live+=1
end
end
end
return live
end

function Scheduler.scoped(self,scope)
local function own(item)
scope:add(`task:{item.name}`,function()
item:cancel()
end)
return item
end

local view={}

function view.every(_,name,interval,callback,options)
return own(Scheduler.every(self,name,interval,callback,options))
end

function view.onRender(_,name,callback,options)
return own(Scheduler.onRender(self,name,callback,options))
end

return(view)
end

local function new(options)
local settings=options or{}

local logger=settings.logger
if not logger then

logger=__ROSCRIPTS_MODULES.k().new():child("scheduler")
end

local self=(setmetatable({
heartbeat=settings.heartbeat,
render=settings.render,
logger=logger,
intervalTasks={},
renderTasks={},
connections={},
running=false,
},Scheduler))

return(self)
end

return{
new=new,
failureLimit=FAILURE_LIMIT,
}end function __ROSCRIPTS_MODULES.p()local v=__ROSCRIPTS_MODULES.cache.p if not v then v={c=__modImpl()}__ROSCRIPTS_MODULES.cache.p=v end return v.c end end do local function __modImpl()









































local Scope={}
Scope.__index=Scope

local function report(self,label,message)
if self.onError then
self.onError(`{self.name}/{label}`,message)
end
end

function Scope.destroyed(self)
return self.dead
end



function Scope.report(self,label,message)
report(self,label,message)
end

function Scope.add(self,label,teardown)
if self.dead then

report(self,label,"registered against a destroyed scope; tearing down immediately")
local ok,err=pcall(teardown)
if not ok then
report(self,label,tostring(err))
end
return
end

table.insert(self.entries,{label=label,teardown=teardown})
end






function Scope.connection(self,connection)
Scope.add(self,"connection",function()

local target=connection
local disconnect=target.Disconnect or target.disconnect
if type(disconnect)=="function"then
disconnect(target)
end
end)

return connection
end

function Scope.instance(self,instance)
Scope.add(self,`instance:{instance.ClassName}`,function()
instance:Destroy()
end)

return instance
end

function Scope.thread(self,thread)
Scope.add(self,"thread",function()
if coroutine.status(thread)=="dead"then
return
end

local scheduler=task
if scheduler and type(scheduler.cancel)=="function"then
scheduler.cancel(thread)
else
coroutine.close(thread)
end
end)

return thread
end






function Scope.set(self,object,property,value)
local readable,previous=pcall(function()
return object[property]
end)

if not readable then
report(self,`set:{property}`,`unreadable property, skipping write: {tostring(previous)}`)
return
end

local written,err=pcall(function()
object[property]=value
end)

if not written then
report(self,`set:{property}`,tostring(err))
return
end

Scope.add(self,`set:{property}`,function()
object[property]=previous
end)
end

function Scope.child(self,name)
local child=(Scope.new(`{self.name}.{name}`,self.onError))

Scope.add(self,`child:{name}`,function()
Scope.destroy(child)
end)


if not self.dead then
child.parent=self
child.parentEntry=self.entries[#self.entries]
end

return(child)
end

function Scope.destroy(self)
if self.dead then
return
end
self.dead=true



local parent=self.parent
local parentEntry=self.parentEntry
self.parent=nil
self.parentEntry=nil
if parent and parentEntry and not parent.dead then
local index=table.find(parent.entries,parentEntry)
if index then
table.remove(parent.entries,index)
end
end


for index=#self.entries,1,-1 do
local entry=self.entries[index]
local ok,err=pcall(entry.teardown)
if not ok then
report(self,entry.label,tostring(err))
end
end

table.clear(self.entries)
end

function Scope.new(name,onError)
local self=(setmetatable({
name=name,
onError=onError,
entries={},
dead=false,
},Scope))

return(self)
end

return{
new=Scope.new,
}end function __ROSCRIPTS_MODULES.q()local v=__ROSCRIPTS_MODULES.cache.q if not v then v={c=__modImpl()}__ROSCRIPTS_MODULES.cache.q=v end return v.c end end do local function __modImpl()

















local MAP={
coreGui="CoreGui",
guiService="GuiService",
lighting="Lighting",
marketplaceService="MarketplaceService",
players="Players",
replicatedStorage="ReplicatedStorage",
runService="RunService",
soundService="SoundService",
starterGui="StarterGui",
stats="Stats",
teleportService="TeleportService",
textChatService="TextChatService",
tweenService="TweenService",
userInputService="UserInputService",
virtualUser="VirtualUser",
workspace="Workspace",
}



local function build(capabilities,dataModel)
local root=dataModel or game
local cloneref=capabilities:get("cloneref")

local services={}
for alias,className in MAP do
local resolved,service=pcall(function()
return root:GetService(className)
end)

if not resolved or not service then
continue
end

if cloneref then
local cloned,clone=pcall(cloneref,service)
if cloned and typeof(clone)=="Instance"then
service=clone
end
end

services[alias]=service
end



if dataModel==nil then
local resolved,gameSettings=pcall(function()
return(UserSettings)():GetService("UserGameSettings")
end)
if resolved and gameSettings then
if cloneref then
local cloned,clone=pcall(cloneref,gameSettings)
if cloned and typeof(clone)=="Instance"then
gameSettings=clone
end
end
services.userGameSettings=gameSettings
end
end

return services
end

return{
build=build,
map=MAP,
}end function __ROSCRIPTS_MODULES.r()local v=__ROSCRIPTS_MODULES.cache.r if not v then v={c=__modImpl()}__ROSCRIPTS_MODULES.cache.r=v end return v.c end end do local function __modImpl()















local Signal=__ROSCRIPTS_MODULES.b()

local SCHEMA_VERSION=1





















































local Settings={}
Settings.__index=Settings



local function coerce(definition,value)
local kind=definition.kind

if kind=="boolean"then
if type(value)~="boolean"then
return nil,`expected a boolean, got {type(value)}`
end
return value,nil
elseif kind=="number"then
if type(value)~="number"or value~=value then
return nil,`expected a number, got {type(value)}`
end

local clamped=value
if definition.min then
clamped=math.max(clamped,definition.min)
end
if definition.max then
clamped=math.min(clamped,definition.max)
end
return clamped,nil
elseif kind=="string"then
if type(value)~="string"then
return nil,`expected a string, got {type(value)}`
end
return value,nil
elseif kind=="enum"then
local options=definition.options
if not options then
return nil,"enum setting declared without options"
end
if type(value)~="string"or not table.find(options,value)then
return nil,`expected one of {table.concat(options,", ")}`
end
return value,nil
elseif kind=="keybind"then

if value==false then
return false,nil
end
if type(value)~="string"or#value==0 then
return nil,"expected a key name or false"
end
return value,nil
elseif kind=="color"then
if type(value)~="table"then
return nil,"expected {r, g, b}"
end

local channels={}
for index=1,3 do
local channel=(value)[index]
if type(channel)~="number"then
return nil,"expected three numeric channels"
end
channels[index]=math.clamp(math.floor(channel+0.5),0,255)
end
return channels,nil
end

return nil,`unknown setting kind "{kind}"`
end

local function equal(a,b)
if type(a)=="table"and type(b)=="table"then
for index=1,3 do
if(a)[index]~=(b)[index]then
return false
end
end
return true
end

return a==b
end

function Settings.define(self,definition)
if self.definitions[definition.id]then
self.logger:warn(`setting "%s" defined twice; keeping the first`,definition.id)
return
end

local value,reason=coerce(definition,definition.default)
if reason then
self.logger:error(`setting "%s" has an invalid default: %s`,definition.id,reason)
return
end

self.definitions[definition.id]=definition
table.insert(self.order,definition.id)



local persisted=self.unclaimed[definition.id]
if persisted~=nil then
self.unclaimed[definition.id]=nil

local coerced,invalid=coerce(definition,persisted)
if invalid then
self.logger:warn(`persisted setting "%s" was invalid (%s); using the default`,definition.id,invalid)
else
value=coerced
end
end

if self.values[definition.id]==nil then
self.values[definition.id]=value
end
end

function Settings.defineMany(self,definitions)
for _,definition in definitions do
Settings.define(self,definition)
end
end

function Settings.definition(self,id)
return self.definitions[id]
end


function Settings.get(self,id)
local current=self.values[id]
if current~=nil then
return current
end

local definition=self.definitions[id]
if definition then
return definition.default
end

self.logger:warn(`read of unknown setting "%s"`,id)
return nil
end

function Settings.set(self,id,value)
local definition=self.definitions[id]
if not definition then
return false,`unknown setting "{id}"`
end

local coerced,reason=coerce(definition,value)
if reason then
return false,reason
end

local previous=self.values[id]
if equal(previous,coerced)then
return true,nil
end

self.values[id]=coerced
self.pendingWrite=true
self.changed:fire(id,coerced,previous)

return true,nil
end

function Settings.reset(self,id)
local definition=self.definitions[id]
if not definition then
return
end

Settings.set(self,id,definition.default)
end



function Settings.observe(self,id,handler)
local connection=self.changed:connect(function(changedId,value)
if changedId==id then
handler(value)
end
end)

handler(Settings.get(self,id))
return connection
end

function Settings.all(self)
return table.clone(self.values)
end

function Settings.categories(self)
local seen={}
local ordered={}

for _,id in self.order do
local category=self.definitions[id].category
if not seen[category]then
seen[category]=true
table.insert(ordered,category)
end
end

return ordered
end

function Settings.byCategory(self,category)
local matching={}
for _,id in self.order do
local definition=self.definitions[id]
if definition.category==category then
table.insert(matching,definition)
end
end

return matching
end

function Settings.load(self)
local ok,stored=self.filesystem:readJson(self.path)
if not ok or type(stored)~="table"then
return false
end

local values=(stored).values
if type(values)~="table"then
self.logger:warn("settings file has no values table; keeping defaults")
return false
end

for id,value in values do
local definition=self.definitions[id]
if not definition then




self.unclaimed[id]=value
continue
end

local coerced,reason=coerce(definition,value)
if reason then
self.logger:warn(`persisted setting "%s" was invalid (%s); using the default`,id,reason)
continue
end

self.values[id]=coerced
end

self.pendingWrite=false
return true
end

function Settings.save(self)
local values={}

for _,id in self.order do
local definition=self.definitions[id]
if not equal(self.values[id],definition.default)then
values[id]=self.values[id]
end
end

for id,value in self.unclaimed do
values[id]=value
end

local ok=self.filesystem:writeJson(self.path,{
version=SCHEMA_VERSION,
values=values,
})

if ok then
self.pendingWrite=false
end

return ok
end

function Settings.dirty(self)
return self.pendingWrite
end



function Settings.flush(self)
if not self.pendingWrite then
return true
end

return Settings.save(self)
end

local function new(options)
local logger=options.logger
if not logger then
logger=__ROSCRIPTS_MODULES.k().new():child("settings")
end

local self=(setmetatable({
changed=Signal.new("settings.changed",function(_,message)
logger:warn(`settings listener failed: %s`,message)
end),
filesystem=options.filesystem,
path=options.path or"settings.json",
logger=logger,
definitions={},
order={},
values={},
unclaimed={},
pendingWrite=false,
},Settings))

return(self)
end

return{
new=new,
schemaVersion=SCHEMA_VERSION,
}end function __ROSCRIPTS_MODULES.s()local v=__ROSCRIPTS_MODULES.cache.s if not v then v={c=__modImpl()}__ROSCRIPTS_MODULES.cache.s=v end return v.c end end do local function __modImpl()













local Json=__ROSCRIPTS_MODULES.j()






















































local ROSCRIPTS="https://api.roscripts.io/v1"



local PER_SOURCE=20

local function encode(text)
return(
string.gsub(text,"[^%w%-_%.~]",function(character)
return string.format("%%%02X",string.byte(character))
end)
)
end

local function text(value)
return if type(value)=="string"and#value>0 then value else nil
end



local function prose(value)
if type(value)~="string"then
return nil
end
local flat=string.gsub(string.gsub(value,"%s+"," "),"^%s*(.-)%s*$","%1")
return if#flat>0 then flat else nil
end


local function featureTags(value)
if type(value)~="table"then
return nil
end
local tags={}
for _,tag in value do
local word=text(tag)
if word then
table.insert(tags,word)
end
end
return if#tags>0 then tags else nil
end


local function gist(tag)
local flat=string.gsub(string.lower(tag),"[^%w]","")
return(string.gsub(flat,"s$",""))
end







local function usefulTags(tags,game)
local gameGist=if game then gist(game)else nil
local kept={}
local seen={}
for _,tag in tags do
local key=gist(tag)
if key==""or seen[key]or(gameGist and key==gameGist)then
continue
end
seen[key]=true
table.insert(kept,tag)
end
return kept
end

local function number(value)
if type(value)=="number"and value==value then
return value
end
return if type(value)=="string"then tonumber(value)or 0 else 0
end


local function placeId(value)
local id=number(value)
return if id>0 then id else nil
end


local function daysFromCivil(year,month,day)
year-=if month<=2 then 1 else 0
local era=(if year>=0 then year else year-399)//400
local yearOfEra=year-era*400
local dayOfYear=(153*(month+(if month>2 then-3 else 9))+2)//5+day-1
local dayOfEra=yearOfEra*365+yearOfEra//4-yearOfEra//100+dayOfYear
return era*146097+dayOfEra-719468
end


local function parseTime(value)
if type(value)~="string"then
return nil
end

local year,month,day,hour,minute,second=string.match(value,"^(%d%d%d%d)%-(%d%d)%-(%d%d)T(%d%d):(%d%d):(%d%d)")
if not year then
return nil
end

local days=daysFromCivil((tonumber(year)),(tonumber(month)),(tonumber(day)))
return days*86400+((tonumber(hour)))*3600+((tonumber(minute)))*60+((tonumber(second)))
end



local function decorative(codepoint)
return(codepoint>=0x2190 and codepoint<=0x2BFF)
or(codepoint>=0x1F000 and codepoint<=0x1FAFF)
or codepoint==0xFE0F
or codepoint==0x200D
end


local function tidyGame(name)
local stripped=string.gsub(string.gsub(name,"%b[]",""),"%b()","")

local ok,kept=pcall(function()
local characters={}
for _,codepoint in utf8.codes(stripped)do
if not decorative(codepoint)then
table.insert(characters,utf8.char(codepoint))
end
end
return table.concat(characters)
end)

local cleaned=string.gsub(string.gsub(if ok then kept else stripped,"%s+"," "),"^%s*(.-)%s*$","%1")
return if#cleaned>0 then cleaned else name
end




local TRUSTED_HOSTS={"roscripts.io"}


local names={roscripts="RoScripts"}


local function register(source,name,host)
names[source]=name
if not table.find(TRUSTED_HOSTS,host)then
table.insert(TRUSTED_HOSTS,host)
end
end










local function trusted(url)
local authority=string.match(url,"^https://([^/?#]+)")
if not authority or string.find(authority,"@",1,true)then
return false
end
local host=string.lower((string.gsub(authority,":%d+$","")))
for _,allowed in TRUSTED_HOSTS do
if host==allowed or string.sub(host,-(#allowed+1))=="."..allowed then
return true
end
end
return false
end



local function imageUrl(value,site)
local url=text(value)
if not url then
return nil
end
if string.sub(url,1,1)=="/"then
url=site..url
end
return if trusted(url)then url else nil
end

local function gameName(value)
local name=text(value)
return if name then tidyGame(name)else nil
end



local function readList(body,locate,read)
local ok,decoded=Json.decode(body)
if not ok then
return false,"unreadable response"
end

local list=if type(decoded)=="table"then locate(decoded)else nil
if type(list)~="table"then
return false,"unexpected response"
end

local scripts={}
for _,entry in list do
if type(entry)~="table"then
continue
end
local readOk,script=pcall(read,entry)
if readOk and script then
table.insert(scripts,script)
end
end

return true,scripts
end

local function field(value,key)
return if type(value)=="table"then value[key]else nil
end






local function readRoScript(entry)
local id,title=text(entry.id),text(entry.title)
if not id or not title or entry.scriptType=="paid"then
return nil
end

local universal=entry.universal==true
return{
id=`roscripts:{id}`,
source="roscripts",
title=title,
game=if universal then nil else gameName(field(entry.game,"name")),
placeId=if universal then nil else placeId(field(entry.game,"placeId")),
universal=universal,
verified=entry.verified==true,
key=entry.key==true,
patched=entry.patched==true,
mobile=nil,
views=number(entry.viewsTotal or entry.views),
likes=number(entry.likeCount),
dislikes=number(entry.dislikeCount),
updated=parseTime(entry.updatedAt)or parseTime(entry.createdAt),
code=nil,
codeUrl=text(entry.loadstring),
image=imageUrl(entry.image,"https://roscripts.io"),
description=prose(entry.description),
author=text(field(entry.owner,"username")),
authorVerified=field(entry.owner,"verified")==true,
runs=nil,
hub=false,
testedOn=nil,
testedHere=nil,
slug=text(entry.slug),
features=featureTags(entry.tags),
}
end

local function roScriptsList(body)
return readList(body,function(decoded)
return field(decoded.result,"scripts")
end,readRoScript)
end

local roscripts={
search=function(query,max)
return`{ROSCRIPTS}/scripts/search?q={encode(query)}&max={max or PER_SOURCE}&patched=0&mode=free&sortBy=accuracy`
end,

forPlace=function(id,max)
return`{ROSCRIPTS}/games/{id}/scripts?max={max}&patched=0&mode=free&sortBy=score`
end,


universal=function(max)
return`{ROSCRIPTS}/scripts?max={max}&universal=1&patched=0&mode=free&sortBy=score`
end,
suggest=function(query)
return`{ROSCRIPTS}/suggest?q={encode(query)}`
end,
parse=roScriptsList,


parseSuggestions=function(body)
local ok,decoded=Json.decode(body)
local result=if ok and type(decoded)=="table"then decoded.result else nil
if type(result)~="table"then
return false,"unexpected response"
end

local suggestions={}
local seen={}
local function add(value)
local suggestion=text(value)
if not suggestion then
return
end
local key=string.lower(suggestion)
if not seen[key]then
seen[key]=true
table.insert(suggestions,suggestion)
end
end

if type(result.games)=="table"then
for _,game in result.games do
local name=gameName(field(game,"name"))
if name then
add(name)
end
end
end
if type(result.titles)=="table"then
for _,title in result.titles do
add(title)
end
end

return true,suggestions
end,
}

return{
roscripts=roscripts,
names=names,
register=register,
parseTime=parseTime,
tidyGame=tidyGame,
trusted=trusted,
usefulTags=usefulTags,
encode=encode,

text=text,
prose=prose,
featureTags=featureTags,
number=number,
placeId=placeId,
gameName=gameName,
imageUrl=imageUrl,
readList=readList,
field=field,
perSource=PER_SOURCE,
}end function __ROSCRIPTS_MODULES.t()local v=__ROSCRIPTS_MODULES.cache.t if not v then v={c=__modImpl()}__ROSCRIPTS_MODULES.cache.t=v end return v.c end end do local function __modImpl()
























local function gather(jobs,timeout,driver)
local results={}
local remaining=#jobs
if remaining==0 then
return results
end

local finished=false
local waiting=nil

local function finish()
if finished then
return
end
finished=true

local thread=waiting
if thread then
waiting=nil
driver.resume(thread)
end
end

for index,job in jobs do
driver.spawn(function()
local ok,value=pcall(job)
if finished then
return
end
if ok then
results[index]=value
end
remaining-=1
if remaining==0 then
finish()
end
end)
end


if not finished then
local timer=driver.delay(timeout,finish)
waiting=coroutine.running()
coroutine.yield()
driver.cancel(timer)
end

return results
end

return gather end function __ROSCRIPTS_MODULES.u()local v=__ROSCRIPTS_MODULES.cache.u if not v then v={c=__modImpl()}__ROSCRIPTS_MODULES.cache.u=v end return v.c end end do local function __modImpl()













local MAX_BYTES=1_500_000


local function kind(bytes)
if string.sub(bytes,1,8)=="\137PNG\r\n\26\n"then
return"png"
elseif string.sub(bytes,1,3)=="\255\216\255"then
return"jpg"
end
return nil
end



local function fileName(url)
local hash=2166136261
for index=1,#url do
hash=bit32.bxor(hash,string.byte(url,index))


hash=(bit32.lshift(hash,24)+hash*403)%4294967296
end
return string.format("%08x",hash)
end




local function cached(path)
local name=string.match(path,"([^/\\]+)$")
if not name then
return nil
end
if string.match(name,"^%x+%.png$")or string.match(name,"^%x+%.jpg$")then
return name
end
return nil
end

return{
kind=kind,
fileName=fileName,
cached=cached,
maxBytes=MAX_BYTES,
}end function __ROSCRIPTS_MODULES.v()local v=__ROSCRIPTS_MODULES.cache.v if not v then v={c=__modImpl()}__ROSCRIPTS_MODULES.cache.v=v end return v.c end end do local function __modImpl()












local Sources=__ROSCRIPTS_MODULES.t()











local WEIGHT={


wholeQuery=2,
everyWord=2,
queryIsTheGame=1.5,

thisGame=2,
universal=0.5,




popularity=3,

approval=1.5,
verified=1,
keyless=0.75,

testedHere=0.75,



freshness=2,


stale=2,
}

local FRESHNESS_DAYS=60
local STALE_AFTER_DAYS=180
local DEAD_AFTER_DAYS=730

local function normalise(text)
return(string.gsub(string.lower(text),"[^%w]",""))
end

local function words(text)
local list={}
for word in string.gmatch(string.lower(text),"%w+")do
table.insert(list,word)
end
return list
end



local function standings(lists)
local standing={}
for _,list in lists do
local count=#list
for _,script in list do
if count<=1 then
standing[script]=0.5
continue
end
local below=0
for _,other in list do
if other.views<script.views then
below+=1
end
end
standing[script]=below/(count-1)
end
end
return standing
end

local function score(script,options,queryWords,query,standing)
local subject=string.lower(if script.game then`{script.title} {script.game}`else script.title)
local total=0

if#query>0 and string.find(subject,query,1,true)then
total+=WEIGHT.wholeQuery
end

if#queryWords>0 then
local all=true
for _,word in queryWords do
if not string.find(subject,word,1,true)then
all=false
break
end
end
if all then
total+=WEIGHT.everyWord
end
end


local game=if script.game then normalise(script.game)else""
local asked=normalise(query)
if#asked>=3 and string.sub(game,1,#asked)==asked then
total+=WEIGHT.queryIsTheGame
end

if options.placeId and script.placeId==options.placeId then
total+=WEIGHT.thisGame
elseif script.universal then
total+=WEIGHT.universal
end

total+=WEIGHT.popularity*standing
total+=WEIGHT.approval*(script.likes+1)/(script.likes+script.dislikes+2)

if script.verified then
total+=WEIGHT.verified
end
if not script.key then
total+=WEIGHT.keyless
end
if script.testedHere then
total+=WEIGHT.testedHere
end

local updated=script.updated
if updated then
local days=math.max(options.now-updated,0)/86400
total+=WEIGHT.freshness*math.exp(-days/FRESHNESS_DAYS)
total-=WEIGHT.stale*math.clamp((days-STALE_AFTER_DAYS)/(DEAD_AFTER_DAYS-STALE_AFTER_DAYS),0,1)
end

return total
end


local function identity(script)
local where=if script.placeId then tostring(script.placeId)elseif script.universal then"universal"else"unfiled"
return`{normalise(script.title)}@{where}`
end

local function rank(lists,options)
local query=string.lower((string.gsub(options.query,"^%s*(.-)%s*$","%1")))
local queryWords=words(query)

local standing=standings(lists)
local best={}
local order={}

for _,list in lists do
for _,script in list do
if script.patched then
continue
end

local key=identity(script)
local value=score(script,options,queryWords,query,standing[script]or 0.5)
local held=best[key]
if not held then
table.insert(order,key)
best[key]={script=script,score=value}
elseif value>held.score then
best[key]={script=script,score=value}
end
end
end

local entries={}
for _,key in order do
table.insert(entries,best[key])
end



table.sort(entries,function(a,b)
if a.score~=b.score then
return a.score>b.score
end
if a.script.views~=b.script.views then
return a.script.views>b.script.views
end
return a.script.id<b.script.id
end)

local ranked={}
for _,entry in entries do
table.insert(ranked,entry.script)
end

return ranked
end

return{
rank=rank,
weight=WEIGHT,
}end function __ROSCRIPTS_MODULES.w()local v=__ROSCRIPTS_MODULES.cache.w if not v then v={c=__modImpl()}__ROSCRIPTS_MODULES.cache.w=v end return v.c end end do local function __modImpl()

















local Registry=__ROSCRIPTS_MODULES.o()
local Sources=__ROSCRIPTS_MODULES.t()
local gather=__ROSCRIPTS_MODULES.u()
local images=__ROSCRIPTS_MODULES.v()
local rank=__ROSCRIPTS_MODULES.w()






















































local SEARCH_TIMEOUT=6
local SUGGEST_TIMEOUT=3
local RUN_TIMEOUT=10
local MAX_RESULTS=20
local MAX_SUGGESTIONS=4
local PREVIEW_SCRIPTS=2
local PICKS=3

local UNIVERSAL_CANDIDATES=8
local IMAGE_TIMEOUT=8
local IMAGE_FOLDER="thumbnails"

local IMAGE_CACHE_LIMIT=300
local RECENT_LIMIT=5


local KNOWN_LIMIT=200


local function withClient(url,client)
if not client or not string.match(url,"^https://api%.roscripts%.io/")then
return url
end
local separator=if string.find(url,"?",1,true)then"&"else"?"
return`{url}{separator}client={Sources.encode(client)}`
end

local function build(options)
local function start(context)
local scope=context.scope




local threads={}
scope:add("requests",function()
for thread in threads do
pcall(task.cancel,thread)
end
table.clear(threads)
end)

local driver={
spawn=function(job)
local thread=nil
thread=task.spawn(function()
job()

if thread then
threads[thread]=nil
end
end)
if thread and coroutine.status(thread)~="dead"then
threads[thread]=true
end
end,
delay=function(seconds,callback)
return task.delay(seconds,callback)
end,
cancel=function(handle)
pcall(task.cancel,handle)
end,
resume=function(thread)
task.spawn(thread)
end,
}

local function fetch(url,accept)

if not Sources.trusted(url)then
return false,"not a script site"
end

local ok,response=context.capabilities:call("request",{
Url=withClient(url,options.client),
Method="GET",
Headers={Accept=accept or"application/json"},
})
if not ok then
return false,tostring(response)
end
if type(response)~="table"then
return false,"no response"
end


local status=tonumber(response.StatusCode)
if response.Success==false or(status and(status<200 or status>=300))then
return false,tostring(response.StatusMessage or(if status then`HTTP {status}`else"request failed"))
end
if type(response.Body)~="string"then
return false,"empty response"
end

return true,response.Body
end



local function simplify(name)
return(string.gsub(string.lower(name),"[^%w]",""))
end
local executor=simplify(context.capabilities.executor or"")


local function markTested(scripts)
if executor==""or executor=="unknown"then
return
end
for _,script in scripts do
local tested=script.testedOn
if tested then
for _,name in tested do
if simplify(name)==executor then
script.testedHere=name
break
end
end
end
end
end


local function fetchList(url,parse)
local fetched,body=fetch(url)
if not fetched then
return nil
end
local parsed,scripts=parse(body)
if not parsed then
return nil
end
markTested(scripts)
return scripts
end

local known={}
local knownCount=0
local function remember(scripts)
for _,script in scripts do
if not known[script.id]then
if knownCount>=KNOWN_LIMIT then
table.clear(known)
knownCount=0
end
knownCount+=1
end
known[script.id]=script
end
end

local placeId=if game.PlaceId>0 then game.PlaceId else nil


local recents={}
local function recordRecent(query)
local lowered=string.lower(query)
for index=#recents,1,-1 do
if string.lower(recents[index])==lowered then
table.remove(recents,index)
end
end
table.insert(recents,1,query)
while#recents>RECENT_LIMIT do
table.remove(recents)
end
end

local function trim(query)
return if type(query)=="string"then(string.gsub(query,"^%s*(.-)%s*$","%1"))else""
end

local sources=options.sites

local function search(rawQuery)
local query=trim(rawQuery)
if#query==0 then
return{scripts={},failed={}}
end
recordRecent(query)

local jobs={}
for _,source in sources do
table.insert(jobs,function()
return fetchList(source.url(query),source.parse)
end)
end

local answers=gather(jobs,SEARCH_TIMEOUT,driver)


local lists={}
local answered={}
for index,source in sources do
local answer=answers[index]
if answer then
table.insert(lists,answer)
answered[source.name]=true
end
end
local failed={}
for _,source in sources do
if not answered[source.name]and not table.find(failed,source.name)then
table.insert(failed,source.name)
end
end

local ranked=rank.rank(lists,{query=query,placeId=placeId,now=os.time()})
local scripts=table.move(ranked,1,math.min(#ranked,MAX_RESULTS),1,{})
remember(scripts)

if#failed>0 then
context.log:info("search for %q went without %s",query,table.concat(failed,", "))
end

return{scripts=scripts,failed=failed}
end

local function suggest(rawQuery)
local query=trim(rawQuery)
if#query==0 then
return{queries={},scripts={}}
end

local answers=gather({
function()
local fetched,body=fetch(Sources.roscripts.suggest(query))
if not fetched then
return nil
end
local parsed,queries=Sources.roscripts.parseSuggestions(body)
return if parsed then queries else nil
end,
function()
return fetchList(Sources.roscripts.search(query,PREVIEW_SCRIPTS),Sources.roscripts.parse)
end,
},SUGGEST_TIMEOUT,driver)

local queries=answers[1]or{}
local scripts=rank.rank({answers[2]or{}},{query=query,placeId=placeId,now=os.time()})
remember(scripts)

return{
queries=table.move(queries,1,math.min(#queries,MAX_SUGGESTIONS),1,{}),
scripts=table.move(scripts,1,math.min(#scripts,PREVIEW_SCRIPTS),1,{}),
}
end



local function topUniversal()
local jobs={}
for _,source in options.universal do
table.insert(jobs,function()
return fetchList(source.url(UNIVERSAL_CANDIDATES),source.parse)
end)
end
local answers=gather(jobs,SEARCH_TIMEOUT,driver)

local lists={}
for index=1,#options.universal do
local answer=answers[index]
if answer then

local universal={}
for _,script in answer do
if script.universal then
table.insert(universal,script)
end
end
table.insert(lists,universal)
end
end

local ranked=rank.rank(lists,{query="",placeId=nil,now=os.time()})
return table.move(ranked,1,math.min(#ranked,PICKS),1,{})
end




local function picks()
local scripts={}
if placeId then
local answers=gather({
function()
return fetchList(Sources.roscripts.forPlace(placeId,PICKS),Sources.roscripts.parse)
end,
},SEARCH_TIMEOUT,driver)
scripts=answers[1]or{}
end

if#scripts==0 then
local universal=topUniversal()
remember(universal)
return{game=nil,scripts=universal,universal=true}
end
remember(scripts)

local name=scripts[1].game
if not name and placeId then
local marketplace=context.services.marketplaceService
local ok,info=pcall(function()
return marketplace:GetProductInfo(placeId)
end)
if ok and type(info)=="table"and type(info.Name)=="string"then
name=Sources.tidyGame(info.Name)
end
end

return{game=name,scripts=scripts,universal=false}
end










local imageCapable=context.capabilities:has("writefile")and context.capabilities:has("getcustomasset")
local imageCache={}
local imageWaiting={}

if imageCapable and context.capabilities:has("listfiles")and context.filesystem:persistent()then


local listed,files=context.capabilities:call("listfiles",`{context.filesystem.root}/{IMAGE_FOLDER}`)
if listed and type(files)=="table"and#files>IMAGE_CACHE_LIMIT then
for _,file in files do
local name=if type(file)=="string"then images.cached(file)else nil
if name then
context.filesystem:delete(`{IMAGE_FOLDER}/{name}`)
end
end
end
end

local function loadImage(url)
local name=images.fileName(url)
for _,extension in{"png","jpg"}do
local path=`{IMAGE_FOLDER}/{name}.{extension}`
if context.filesystem:exists(path)then
local ok,content=context.capabilities:call("getcustomasset",`{context.filesystem.root}/{path}`)
if ok and type(content)=="string"then
return content
end
end
end

local answers=gather({
function()
local fetched,body=fetch(url,"image/png,image/jpeg,image/*")
return if fetched then body else nil
end,
},IMAGE_TIMEOUT,driver)

local bytes=answers[1]
if type(bytes)~="string"or#bytes>images.maxBytes then
return nil
end
local extension=images.kind(bytes)
if not extension then
return nil
end

local path=`{IMAGE_FOLDER}/{name}.{extension}`
if not context.filesystem:write(path,bytes)then
return nil
end
local ok,content=context.capabilities:call("getcustomasset",`{context.filesystem.root}/{path}`)
return if ok and type(content)=="string"then content else nil
end

local function thumbnail(id)
local script=if type(id)=="string"then known[id]else nil
local url=script and script.image
if not url or not imageCapable or not context.filesystem:persistent()then
return nil
end

local cached=imageCache[url]
if cached~=nil then
return if type(cached)=="string"then cached else nil
end

local waiting=imageWaiting[url]
if waiting then
table.insert(waiting,coroutine.running())
coroutine.yield()
local settled=imageCache[url]
return if type(settled)=="string"then settled else nil
end

imageWaiting[url]={}
local content=loadImage(url)
imageCache[url]=content or false

local others=imageWaiting[url]
imageWaiting[url]=nil
for _,thread in others do
task.spawn(thread)
end

return content
end






local detailed={}
local function details(id)
local script=if type(id)=="string"then known[id]else nil
if not script then
return nil
end

local source=options.details
if source and source.wants(script)and not detailed[script.id]then
detailed[script.id]=true
local answers=gather({
function()
local fetched,body=fetch(source.url(script))
if not fetched then
return nil
end
local parsed,found=source.parse(body)
return if parsed then found else nil
end,
},SUGGEST_TIMEOUT,driver)

local found=answers[1]
if found then
script.description=script.description or found.description
script.author=script.author or found.author
script.authorVerified=script.authorVerified or found.authorVerified
script.features=script.features or found.features
else

detailed[script.id]=nil
end
end

return{
description=script.description,
author=script.author,
authorVerified=script.authorVerified,
features=script.features,
}
end






local function run(id)
local script=if type(id)=="string"then known[id]else nil
if not script then
return false,"unknown script"
end
if not context.capabilities:has("loadstring")then
return false,"this executor cannot run scripts"
end

local code=script.code
local codeUrl=script.codeUrl
if not code and codeUrl then
local answers=gather({
function()
local fetched,body=fetch(codeUrl)
return if fetched then body else nil
end,
},RUN_TIMEOUT,driver)
code=answers[1]
end
if not code then
return false,"could not fetch the script"
end


local chunkName=string.gsub(script.title,"[^%w%s%-_|]","")
local ok,chunk,reason=context.capabilities:call("loadstring",code,chunkName)
if not ok or type(chunk)~="function"then
return false,`the script does not compile: {tostring(reason or chunk)}`
end

task.spawn(function()
local ran,err=pcall(chunk)
if not ran then
context.log:warn("%s errored: %s",script.title,tostring(err))
if options.onScriptError then
options.onScriptError(script.title,tostring(err))
end
end
end)

return true,nil
end

return{
search=search,
suggest=suggest,
picks=picks,
thumbnail=thumbnail,
details=details,
run=run,
recents=function()
return table.clone(recents)
end,
forget=function(query)
local lowered=string.lower(trim(query))
for index=#recents,1,-1 do
if string.lower(recents[index])==lowered then
table.remove(recents,index)
end
end
end,
}
end

return{
id="scriptSearch",
name="Script Search",
category="Scripts",
description=options.description,
capabilities={"request"},
start=start,
}
end

return{
build=build,
withClient=withClient,
}end function __ROSCRIPTS_MODULES.x()local v=__ROSCRIPTS_MODULES.cache.x if not v then v={c=__modImpl()}__ROSCRIPTS_MODULES.cache.x=v end return v.c end end do local function __modImpl()









local FONT="rbxassetid://16658221428"

local PANEL_FILL=ColorSequence.new({
ColorSequenceKeypoint.new(0,Color3.fromRGB(25,25,25)),
ColorSequenceKeypoint.new(0.35,Color3.fromRGB(10,10,10)),
ColorSequenceKeypoint.new(1,Color3.fromRGB(10,10,10)),
})




local function panelShade(fromBottom,height)
local t=math.clamp(fromBottom/math.max(height,1),0,1)
local keypoints=PANEL_FILL.Keypoints
for index=2,#keypoints do
local below,above=keypoints[index-1],keypoints[index]
if t<=above.Time then
local span=above.Time-below.Time
return below.Value:Lerp(above.Value,if span>0 then(t-below.Time)/span else 0)
end
end
return keypoints[#keypoints].Value
end

local palette={
white=Color3.fromRGB(255,255,255),
black=Color3.fromRGB(0,0,0),

accent=Color3.fromRGB(90,130,255),


placeholder=Color3.fromRGB(120,120,120),

font=Font.new(FONT,Enum.FontWeight.Medium,Enum.FontStyle.Normal),
fontStrong=Font.new(FONT,Enum.FontWeight.SemiBold,Enum.FontStyle.Normal),


barFill=ColorSequence.new({
ColorSequenceKeypoint.new(0,Color3.fromRGB(25,25,25)),
ColorSequenceKeypoint.new(1,Color3.fromRGB(10,10,10)),
}),
panelFill=PANEL_FILL,

panelFillRotation=270,
panelShade=panelShade,
controlFill=ColorSequence.new({
ColorSequenceKeypoint.new(0,Color3.fromRGB(20,20,20)),
ColorSequenceKeypoint.new(1,Color3.fromRGB(60,60,60)),
}),


sheen=NumberSequence.new({
NumberSequenceKeypoint.new(0,0.9187),
NumberSequenceKeypoint.new(0.806,0.6562),
NumberSequenceKeypoint.new(1,0),
}),
sheenSoft=NumberSequence.new({
NumberSequenceKeypoint.new(0,0.9375),
NumberSequenceKeypoint.new(0.9235,0.8062),
NumberSequenceKeypoint.new(1,0.675),
}),

radiusPill=UDim.new(1,0),
radiusControl=UDim.new(0,20),
radiusPanel=UDim.new(0,35),

shadowTransparency=0.7,
}

return palette end function __ROSCRIPTS_MODULES.y()local v=__ROSCRIPTS_MODULES.cache.y if not v then v={c=__modImpl()}__ROSCRIPTS_MODULES.cache.y=v end return v.c end end do local function __modImpl()











local function interactive(root,enabled)
local function set(instance)
if instance:IsA("GuiButton")or instance:IsA("TextBox")then
instance.Interactable=enabled
end
end

set(root)
for _,descendant in root:GetDescendants()do
set(descendant)
end
end

return interactive end function __ROSCRIPTS_MODULES.z()local v=__ROSCRIPTS_MODULES.cache.z if not v then v={c=__modImpl()}__ROSCRIPTS_MODULES.cache.z=v end return v.c end end do local function __modImpl()










local icons={
home=9080449299,
player=9080470458,
scripts=9080478424,
settings=3605022185,

search=100604009889706,

chevron=88479147175134,
avatarFallback=18649057880,

fly=9134755504,
noclip=14385986465,
fling=9134785384,
refresh=9134761478,
respawn=9134762943,
session=9080475789,
reset=4400696294,

float=9134778004,
serverhop=4335479121,

brightness=9134778004,
volume=9134774810,

timer=4400696294,
stopwatch=4400696294,
}



local sprites={
eye={sheet=16898613353,offset=Vector2.new(771,563),size=Vector2.new(48,48)},
}


local function sprite(name)
local entry=sprites[name]
if not entry then
return{Image=""}
end

return{
Image=`rbxassetid://{entry.sheet}`,
ImageRectOffset=entry.offset,
ImageRectSize=entry.size,
}
end

local function asset(name)
local id=icons[name]
if not id then
return""
end

return`rbxassetid://{id}`
end

local function all()
local assets={}
for name in icons do
table.insert(assets,asset(name))
end
for _,entry in sprites do
local image=`rbxassetid://{entry.sheet}`
if not table.find(assets,image)then
table.insert(assets,image)
end
end

return assets
end

return{
icons=icons,
asset=asset,
sprite=sprite,
all=all,
}end function __ROSCRIPTS_MODULES.A()local v=__ROSCRIPTS_MODULES.cache.A if not v then v={c=__modImpl()}__ROSCRIPTS_MODULES.cache.A=v end return v.c end end do local function __modImpl()












local Context=__ROSCRIPTS_MODULES.h()
local State=__ROSCRIPTS_MODULES.c()
local palette=__ROSCRIPTS_MODULES.y()















local REST={
textTransparency=0.2,
glowTransparency=0.85,
}

local HOVERED={
textTransparency=0,
glowTransparency=0.7,
}


local TAP_HOLD=0.12


local FULL={height=36,text=18,minWidth=70,inset=16}
local COMPACT={height=28,text=15,minWidth=56,inset=12}

local function pillButton(context,props)
local create,motion,scope=context.create,context.motion,context.scope
local metrics=if props.compact then COMPACT else FULL


local apply
local pill
local hovered=false

pill=create("TextButton",{
Text=props.text,
TextColor3=palette.black,
TextTransparency=REST.textTransparency,
TextSize=metrics.text,
FontFace=palette.fontStrong,
AutoButtonColor=false,
Size=UDim2.fromOffset(metrics.minWidth,metrics.height),
AutomaticSize=Enum.AutomaticSize.X,
BackgroundColor3=palette.white,
BackgroundTransparency=0,
BorderSizePixel=0,
On={
Activated=function()
if pill.Interactable and not hovered then
apply(HOVERED)
scope:thread(task.delay(TAP_HOLD,function()
if not hovered then
apply(REST)
end
end))
end
props.onActivate()
end,


MouseEnter=function()
if pill.Interactable then
hovered=true
apply(HOVERED)
end
end,
MouseLeave=function()
hovered=false
if pill.Interactable then
apply(REST)
end
end,
},
create("UICorner",{CornerRadius=palette.radiusControl}),

create("UIPadding",{
PaddingLeft=UDim.new(0,metrics.inset),
PaddingRight=UDim.new(0,metrics.inset),
}),
})

local glow=create("UIShadow",{
BlurRadius=UDim.new(0,15),
Color=palette.white,
Offset=UDim2.fromOffset(0,2),
Transparency=REST.glowTransparency,
Parent=pill,
})

function apply(look)
motion.play(pill,"pillHover",{TextTransparency=look.textTransparency})
motion.play(glow,"pillHover",{Transparency=look.glowTransparency})
end

return pill
end

return pillButton end function __ROSCRIPTS_MODULES.B()local v=__ROSCRIPTS_MODULES.cache.B if not v then v={c=__modImpl()}__ROSCRIPTS_MODULES.cache.B=v end return v.c end end do local function __modImpl()






local Sources=__ROSCRIPTS_MODULES.t()


local function count(value)
local n=math.max(math.floor(value),0)
local function scaled(divisor,suffix)
local amount=n/divisor
if amount<10 then
local tenths=math.floor(amount*10)/10
if tenths==math.floor(tenths)then
return`{math.floor(tenths)}{suffix}`
end
return`{tenths}{suffix}`
end
return`{math.floor(amount)}{suffix}`
end

if n>=1e9 then
return scaled(1e9,"B")
elseif n>=1e6 then
return scaled(1e6,"M")
elseif n>=1e3 then
return scaled(1e3,"K")
end
return tostring(n)
end

local UNITS={
{seconds=31536E3,suffix="y"},
{seconds=2592E3,suffix="mo"},
{seconds=6048E2,suffix="w"},
{seconds=86400,suffix="d"},
{seconds=3600,suffix="h"},
{seconds=60,suffix="m"},
}


local function ago(seconds)
local s=math.max(seconds,0)
if s<60 then
return"just now"
end

for _,unit in UNITS do
if s>=unit.seconds then
return`{math.floor(s/unit.seconds)}{unit.suffix} ago`
end
end
return"just now"
end


local PLACE_LIMIT=22


local function place(name,limit)
local most=limit or PLACE_LIMIT
local length=utf8.len(name)or#name
if length<=most then
return name
end


local cut=utf8.offset(name,most)or(most+1)
local kept=string.sub(name,1,cut-1)
local space=0
for index=#kept,1,-1 do
if string.sub(kept,index,index)==" "then
space=index
break
end
end
if space>#kept/2 then
kept=string.sub(kept,1,space-1)
end
kept=string.gsub(kept,"[%s%p]+$","")
return`{kept}…`
end



local function lead(script,now,where)
local parts={}

if where~=false then
if script.universal then
table.insert(parts,"Universal")
elseif script.game then
table.insert(parts,place(script.game))
end
end

if script.updated then
table.insert(parts,ago(now-script.updated))
end

return table.concat(parts," · ")
end

return{
count=count,
ago=ago,
place=place,
lead=lead,
}end function __ROSCRIPTS_MODULES.C()local v=__ROSCRIPTS_MODULES.cache.C if not v then v={c=__modImpl()}__ROSCRIPTS_MODULES.cache.C=v end return v.c end end do local function __modImpl()











local Context=__ROSCRIPTS_MODULES.h()
local Create=__ROSCRIPTS_MODULES.d()
local Format=__ROSCRIPTS_MODULES.C()
local Sources=__ROSCRIPTS_MODULES.t()
local icons=__ROSCRIPTS_MODULES.A()
local palette=__ROSCRIPTS_MODULES.y()









local ROW_TAGS=2

local ROW_HEIGHT=56
local FEATURE_HEIGHT=92
local PICK_HEIGHT=148







local function thumbnail(context,script,radius)
local create,motion=context.create,context.motion
local corner=UDim.new(0,radius)

local base
local placeId=script.placeId
if placeId then
base=create("ImageLabel",{
BackgroundColor3=Color3.fromRGB(40,40,40),
BorderSizePixel=0,
Image=`rbxthumb://type=Asset&id={placeId}&w=480&h=270`,
ScaleType=Enum.ScaleType.Crop,
create("UICorner",{CornerRadius=corner}),
})
else
base=create("Frame",{
BackgroundColor3=palette.white,
BackgroundTransparency=0.9,
BorderSizePixel=0,
create("UICorner",{CornerRadius=corner}),
create("ImageLabel",{
AnchorPoint=Vector2.new(0.5,0.5),
Position=UDim2.fromScale(0.5,0.5),
Size=UDim2.fromScale(0.45,0.45),
BackgroundTransparency=1,
Image=icons.asset("scripts"),
ImageTransparency=0.3,
ScaleType=Enum.ScaleType.Fit,
create("UIAspectRatioConstraint",{AspectRatio=1}),
}),
})
end

if script.image then

local own=create("ImageLabel",{
Size=UDim2.fromScale(1,1),
BackgroundTransparency=1,
Image="",
ScaleType=Enum.ScaleType.Crop,
ZIndex=2,
create("UICorner",{CornerRadius=corner}),
Parent=base,
})

context.scope:thread(task.spawn(function()
local ok,content=context.features:invoke("scriptSearch.thumbnail",script.id)
if ok and type(content)=="string"then
own.ImageTransparency=1
own.Image=content
motion.play(own,"contentIn",{ImageTransparency=0})
end
end))
end

return base
end


local function sizedThumbnail(context,script,height,radius)
local thumb=thumbnail(context,script,radius)
thumb.Size=UDim2.fromOffset(math.round(height*16/9),height)
return thumb
end

local function tag(create,text,accent,order)
return create("Frame",{
LayoutOrder=order,
AutomaticSize=Enum.AutomaticSize.X,
Size=UDim2.fromOffset(0,18),
BackgroundColor3=if accent then palette.accent else palette.white,
BackgroundTransparency=if accent then 0.75 else 0.9,
BorderSizePixel=0,
create("UICorner",{CornerRadius=palette.radiusPill}),
create("UIPadding",{PaddingLeft=UDim.new(0,7),PaddingRight=UDim.new(0,7)}),
create("TextLabel",{
AutomaticSize=Enum.AutomaticSize.X,
Size=UDim2.fromOffset(0,18),
BackgroundTransparency=1,
Text=text,
TextColor3=palette.white,
TextTransparency=0.2,
TextSize=12,
FontFace=palette.font,
}),
})
end



local function tagsFor(script)
local list={}
if script.verified then
table.insert(list,{text="Verified",accent=true})
end
if script.key then
table.insert(list,{text="Key",accent=false})
end
if script.testedHere then
table.insert(list,{text=`Tested on {script.testedHere}`,accent=false})
end
if script.hub then
table.insert(list,{text="Hub",accent=false})
end
if script.mobile then
table.insert(list,{text="Mobile",accent=false})
end
return list
end

local function tags(create,script,limit)
local row=create("Frame",{
AutomaticSize=Enum.AutomaticSize.X,
Size=UDim2.fromOffset(0,18),
BackgroundTransparency=1,
create("UIListLayout",{
FillDirection=Enum.FillDirection.Horizontal,
Padding=UDim.new(0,5),
SortOrder=Enum.SortOrder.LayoutOrder,
VerticalAlignment=Enum.VerticalAlignment.Center,
}),
})

for index,entry in tagsFor(script)do
if limit and index>limit then
break
end
tag(create,entry.text,entry.accent,index).Parent=row
end

return row
end

local function label(create,text,size,strong,transparency)
return create("TextLabel",{
Size=UDim2.new(1,0,0,size),
BackgroundTransparency=1,
Text=text,
TextColor3=palette.white,
TextTransparency=transparency,
TextSize=size,
TextTruncate=Enum.TextTruncate.AtEnd,
TextXAlignment=Enum.TextXAlignment.Left,
FontFace=if strong then palette.fontStrong else palette.font,
})
end



local function titleWithTags(create,script,size,limit)
local title=label(create,script.title,size,true,0)
title.AutomaticSize=Enum.AutomaticSize.X
title.Size=UDim2.fromOffset(0,size)
create("UIFlexItem",{FlexMode=Enum.UIFlexMode.Shrink,Parent=title})

local tagRow=tags(create,script,limit)
tagRow.LayoutOrder=1

return create("Frame",{
Size=UDim2.new(1,0,0,size),
BackgroundTransparency=1,
create("UIListLayout",{
FillDirection=Enum.FillDirection.Horizontal,
Padding=UDim.new(0,8),
SortOrder=Enum.SortOrder.LayoutOrder,
VerticalAlignment=Enum.VerticalAlignment.Center,
}),
title,
tagRow,
})
end




local function metaLine(create,lead,views,size,transparency,extra)
local line=create("Frame",{
Size=UDim2.new(1,0,0,size),
BackgroundTransparency=1,
create("UIListLayout",{
FillDirection=Enum.FillDirection.Horizontal,
Padding=UDim.new(0,4),
SortOrder=Enum.SortOrder.LayoutOrder,
VerticalAlignment=Enum.VerticalAlignment.Center,
}),
})

local function text(value,order,shrink)
local piece=label(create,value,size,false,transparency)
piece.AutomaticSize=Enum.AutomaticSize.X
piece.Size=UDim2.fromOffset(0,size)
piece.LayoutOrder=order
if shrink then
create("UIFlexItem",{FlexMode=Enum.UIFlexMode.Shrink,Parent=piece})
end
piece.Parent=line
end

if lead~=""then
text(lead,1,true)
text("·",2,false)
end

local glyph=math.floor(size*0.95+0.5)
local eye=create("ImageLabel",{
LayoutOrder=3,
Size=UDim2.fromOffset(glyph,glyph),
BackgroundTransparency=1,
ImageColor3=palette.white,
ImageTransparency=transparency,
ScaleType=Enum.ScaleType.Fit,
Parent=line,
})
for key,value in icons.sprite("eye")do
eye[key]=value
end
text(Format.count(views),4,false)
local after=extra or{}
for index,value in after do
text("·",3+index*2,false)
text(value,4+index*2,false)
end

return line
end


local function stack(create,position,size,lines)
local frame=create("Frame",{
Position=position,
Size=size,
BackgroundTransparency=1,
create("UIListLayout",{
Padding=UDim.new(0,5),
SortOrder=Enum.SortOrder.LayoutOrder,
}),
})
for order,line in lines do
line.LayoutOrder=order
line.Parent=frame
end
return frame
end


local function surface(context,props,rest,hovered,radius)
local create,motion=context.create,context.motion

local root=create("TextButton",{
Text="",
AutoButtonColor=false,
BackgroundColor3=palette.white,
BackgroundTransparency=rest,
BorderSizePixel=0,
create("UICorner",{CornerRadius=UDim.new(0,radius)}),
On={
Activated=function()
props.onSelect(props.script)
end,
},
})



context.scope:connection(root.MouseEnter:Connect(function()
if root.Interactable then
motion.play(root,"rowHover",{BackgroundTransparency=hovered})
end
end))
context.scope:connection(root.MouseLeave:Connect(function()
if root.Interactable then
motion.play(root,"rowHover",{BackgroundTransparency=rest})
end
end))

return root
end


local function rim(create,parent)
create("UIStroke",{
ApplyStrokeMode=Enum.ApplyStrokeMode.Border,
Color=palette.white,
Transparency=0.8,
Parent=parent,
create("UIGradient",{Transparency=palette.sheen,Rotation=90}),
})
end

local function row(context,props)
local create=context.create
local script=props.script

local root=surface(context,props,1,0.95,18)
root.Size=UDim2.new(1,0,0,ROW_HEIGHT)

local thumb=sizedThumbnail(context,script,38,8)
thumb.AnchorPoint=Vector2.new(0,0.5)
thumb.Position=UDim2.new(0,10,0.5,0)
thumb.Parent=root

local left=10+thumb.Size.X.Offset+12
stack(create,UDim2.fromOffset(left,10),UDim2.new(1,-(left+14),0,36),{
titleWithTags(create,script,16,ROW_TAGS),
metaLine(create,Format.lead(script,os.time()),script.views,14,0.45),
}).Parent=
root

return root
end

local function feature(context,props)
local create=context.create
local script=props.script

local root=surface(context,props,0.94,0.91,24)
root.Size=UDim2.new(1,0,0,FEATURE_HEIGHT)
rim(create,root)

local thumb=sizedThumbnail(context,script,64,14)
thumb.AnchorPoint=Vector2.new(0,0.5)
thumb.Position=UDim2.new(0,14,0.5,0)
thumb.Parent=root

local left=14+thumb.Size.X.Offset+14
stack(create,UDim2.fromOffset(left,14),UDim2.new(1,-(left+18),0,64),{
label(create,script.title,18,true,0),
metaLine(create,Format.lead(script,os.time()),script.views,14,0.45),
tags(create,script),
}).Parent=
root

return root
end

local function pick(context,props)
local create=context.create
local script=props.script

local root=surface(context,props,0.94,0.91,22)
rim(create,root)


local thumb=thumbnail(context,script,14)
thumb.Position=UDim2.fromOffset(8,8)
thumb.Size=UDim2.new(1,-16,1,0)
create("UIAspectRatioConstraint",{
AspectRatio=1.7777777777777777,
DominantAxis=Enum.DominantAxis.Width,
Parent=thumb,
})
thumb.Parent=root


local lead=Format.lead(script,os.time(),false)
stack(create,UDim2.new(0,14,1,-48),UDim2.new(1,-28,0,36),{
titleWithTags(create,script,16,1),
metaLine(create,lead,script.views,13,0.45),
}).Parent=
root

return root
end

return{
row=row,
feature=feature,
pick=pick,

thumbnail=thumbnail,
tags=tags,
metaLine=metaLine,
rowHeight=ROW_HEIGHT,
featureHeight=FEATURE_HEIGHT,
pickHeight=PICK_HEIGHT,
}end function __ROSCRIPTS_MODULES.D()local v=__ROSCRIPTS_MODULES.cache.D if not v then v={c=__modImpl()}__ROSCRIPTS_MODULES.cache.D=v end return v.c end end do local function __modImpl()













local Context=__ROSCRIPTS_MODULES.h()
local Create=__ROSCRIPTS_MODULES.d()
local Format=__ROSCRIPTS_MODULES.C()
local Sources=__ROSCRIPTS_MODULES.t()
local State=__ROSCRIPTS_MODULES.c()
local palette=__ROSCRIPTS_MODULES.y()
local pillButton=__ROSCRIPTS_MODULES.B()
local scriptTile=__ROSCRIPTS_MODULES.D()























local INSET=20

local PANEL_WIDTH=550

local GAP=16
local THUMB=Vector2.new(192,108)
local BUTTON_HEIGHT=36
local DESCRIPTION_SIZE=15
local DESCRIPTION_LINE=19
local DESCRIPTION_LINES=3
local DESCRIPTION_TRANSPARENCY=0.3

local FEATURE_LINE=15
local FEATURE_LIMIT=6
local FEATURE_TRANSPARENCY=0.5
local NOTES_GAP=6
local RUN="Run script"

local RUN_WIDTH=132

local DONE_SECONDS=0.6

local RUN_TEXT_TRANSPARENCY=0.2

local RISE=16

local function approval(script)
local votes=script.likes+script.dislikes
if votes==0 then
return nil
end
return`{math.round(script.likes/votes*100)}% liked`
end

local function text(create,props)
props.BackgroundTransparency=1
props.TextColor3=palette.white
props.TextXAlignment=props.TextXAlignment or Enum.TextXAlignment.Left
props.FontFace=props.FontFace or palette.font
return create("TextLabel",props)
end


local INFO_GAP=5
local TITLE_SIZE=20
local TITLE_LINE=23

local TITLE_CHAR=9.5



local function heightFor(topHeight,notesHeight)
local height=INSET+math.max(THUMB.Y,topHeight)+GAP+BUTTON_HEIGHT+INSET
if notesHeight and notesHeight>0 then
height+=notesHeight+GAP
end
return height
end

local function scriptPrompt(context,props)
local scale=props.scale or function()
return 1
end
local create,motion,scope=context.create,context.motion,context.scope

local height=State.value(scope,heightFor(0,nil))



local root=create("Frame",{
Size=function(use)
return UDim2.new(1,0,0,use(height))
end,
BackgroundTransparency=1,
})
root:SetAttribute("Cascade",true)


local body=create("Frame",{
LayoutOrder=1,
Size=UDim2.fromScale(1,1),
BackgroundTransparency=1,
Parent=root,
})
body:SetAttribute("Cascade",true)

local status=State.value(scope,"")
local runLabel=State.value(scope,RUN)
local current=nil
local running=false
local contentScope=nil


local run
local function relabel(label)
motion.play(run,"contentOut",{TextTransparency=1})
task.wait(motion.presets.contentOut.duration)
runLabel:set(label)
motion.play(run,"contentIn",{TextTransparency=RUN_TEXT_TRANSPARENCY})
end

run=pillButton(context,{
text=runLabel,
onActivate=function()
local script=current
if running or not script then
return
end
running=true
status:set("")

scope:thread(task.spawn(function()
relabel("Running")
local ok,reason=props.onRun(script)
if current~=script then
running=false
return
end
if ok then
relabel("Done")
task.wait(DONE_SECONDS)
running=false
if current==script then
props.onClose()
end
else
status:set(`Couldn't run it: {reason or"unknown error"}.`)
relabel("Try again")
running=false
end
end))
end,
})
run.LayoutOrder=4
run.AutomaticSize=Enum.AutomaticSize.None
run.Size=UDim2.fromOffset(RUN_WIDTH,BUTTON_HEIGHT)
run.AnchorPoint=Vector2.new(1,1)
run.Position=UDim2.new(1,-INSET,1,-INSET)
run.Parent=root

local cancel=create("TextButton",{
LayoutOrder=3,
AnchorPoint=Vector2.new(1,1),
Position=UDim2.new(1,-(INSET+RUN_WIDTH+12),1,-INSET),
Size=UDim2.fromOffset(76,BUTTON_HEIGHT),
AutoButtonColor=false,
BackgroundTransparency=1,
Text="Cancel",
TextColor3=palette.white,
TextTransparency=0.4,
TextSize=16,
FontFace=palette.fontStrong,
On={
Activated=function()
props.onClose()
end,
},
Parent=root,
})
scope:connection(cancel.MouseEnter:Connect(function()
if cancel.Interactable then
motion.play(cancel,"pillHover",{TextTransparency=0.1})
end
end))
scope:connection(cancel.MouseLeave:Connect(function()
if cancel.Interactable then
motion.play(cancel,"pillHover",{TextTransparency=0.4})
end
end))


text(create,{
LayoutOrder=2,
AnchorPoint=Vector2.new(0,0.5),
Position=UDim2.new(0,INSET+4,1,-(INSET+BUTTON_HEIGHT/2)),
Size=UDim2.new(1,-(INSET*2+RUN_WIDTH+100),0,16),
Text=status,
TextTransparency=0.3,
TextSize=14,
TextTruncate=Enum.TextTruncate.AtEnd,
Parent=root,
})

local function fill(script)
if contentScope then
contentScope:destroy()
end
contentScope=scope:child("script")
local contentContext=Context.within(context,contentScope)
local make=contentContext.create

local thumb=scriptTile.thumbnail(contentContext,script,16)
thumb.LayoutOrder=1
thumb.Position=UDim2.fromOffset(INSET,INSET)
thumb.Size=UDim2.fromOffset(THUMB.X,THUMB.Y)
thumb.Parent=body



local source=Sources.names[script.source]or script.source
local function origin(author)
local parts={}
if props.showSource then
table.insert(parts,source)
end
if author then
table.insert(parts,`by {author}`)
end
return table.concat(parts," · ")
end

local extra={}
if script.runs then
table.insert(extra,`{Format.count(script.runs)} runs`)
end
local liked=approval(script)
if liked then
table.insert(extra,liked)
end
local stats=scriptTile.metaLine(make,Format.lead(script,os.time()),script.views,14,0.45,extra)
stats.LayoutOrder=2

local tagRow=scriptTile.tags(make,script)
tagRow.LayoutOrder=5
local hasTags=#tagRow:GetChildren()>1
local left=INSET+THUMB.X+18
local infoWidth=PANEL_WIDTH-left-INSET



local shownAuthor=script.author
local originText=origin(script.author)
local originLabel=text(make,{
LayoutOrder=3,
Size=UDim2.new(1,0,0,14),
Text=originText,
Visible=originText~="",
TextTransparency=0.45,
TextSize=14,
TextTruncate=Enum.TextTruncate.AtEnd,
})


local title=text(make,{
LayoutOrder=1,
Size=UDim2.fromScale(1,0),
AutomaticSize=Enum.AutomaticSize.Y,
Text=script.title,
TextSize=TITLE_SIZE,
TextWrapped=true,
TextTruncate=Enum.TextTruncate.AtEnd,
FontFace=palette.fontStrong,
})
make("UISizeConstraint",{MaxSize=Vector2.new(math.huge,TITLE_LINE*2),Parent=title})

local info=make("Frame",{
LayoutOrder=2,
Position=UDim2.fromOffset(left,INSET),
Size=UDim2.new(1,-(left+INSET),0,0),
AutomaticSize=Enum.AutomaticSize.Y,
BackgroundTransparency=1,
make("UISizeConstraint",{MinSize=Vector2.new(0,THUMB.Y)}),
make("UIListLayout",{
Padding=UDim.new(0,INFO_GAP),
SortOrder=Enum.SortOrder.LayoutOrder,
VerticalAlignment=Enum.VerticalAlignment.Center,
}),
title,
originLabel,
stats,
Parent=body,
})
if hasTags then
tagRow.Parent=info
else
tagRow:Destroy()
end
info:SetAttribute("Cascade",true)





local titleLines=math.clamp(math.ceil((utf8.len(script.title)or#script.title)*TITLE_CHAR/infoWidth),1,2)
local topEstimated=titleLines*TITLE_LINE+INFO_GAP+14
if originText~=""then
topEstimated+=INFO_GAP+14
end
if hasTags then
topEstimated+=INFO_GAP+18
end
local top=State.value(contentScope,topEstimated)

local notes=make("Frame",{
LayoutOrder=3,
Position=function(use)
return UDim2.fromOffset(INSET+4,INSET+math.max(THUMB.Y,use(top))+GAP)
end,
Size=UDim2.new(1,-(INSET+4)*2,0,0),
AutomaticSize=Enum.AutomaticSize.Y,
BackgroundTransparency=1,
make("UIListLayout",{Padding=UDim.new(0,NOTES_GAP),SortOrder=Enum.SortOrder.LayoutOrder}),
Parent=body,
})
notes:SetAttribute("Cascade",true)

local estimated=0
local function measured(frame)
return frame.AbsoluteSize.Y/scale()
end
local function refresh()
if current==script then
local notesHeight=if estimated>0 then(if measured(notes)>0 then measured(notes)else estimated)else 0
height:set(heightFor(top:get(),notesHeight))
end
end
contentScope:connection(notes:GetPropertyChangedSignal("AbsoluteSize"):Connect(refresh))
contentScope:connection(info:GetPropertyChangedSignal("AbsoluteSize"):Connect(function()
local size=measured(info)
if size>0 then
top:set(size)
refresh()
end
end))

local function arrive(label,arriving,rest)
if arriving then
motion.play(label,"contentIn",{TextTransparency=rest})
end
end


local function showFeatures(features,arriving)
if info:FindFirstChild("features")then
return
end
local useful=Sources.usefulTags(features,script.game)
if#useful==0 then
return
end
local shown=table.move(useful,1,math.min(#useful,FEATURE_LIMIT),1,{})
local label=text(make,{
Name="features",
LayoutOrder=4,
Size=UDim2.new(1,0,0,FEATURE_LINE),
Text=string.lower(table.concat(shown," · ")),
TextTransparency=if arriving then 1 else FEATURE_TRANSPARENCY,
TextSize=13,
TextTruncate=Enum.TextTruncate.AtEnd,
Parent=info,
})
top:set(top:get()+INFO_GAP+FEATURE_LINE)
refresh()
arrive(label,arriving,FEATURE_TRANSPARENCY)
end

local function trimmed(value)
return string.lower((string.gsub(value,"^%s*(.-)%s*$","%1")))
end



local function describe(description,arriving)
local said=trimmed(description)
if notes:FindFirstChild("description")or said==""or string.find(trimmed(script.title),said,1,true)then
return
end
local width=PANEL_WIDTH-(INSET+4)*2
local lines=math.clamp(math.ceil(#description*7.2/width),1,DESCRIPTION_LINES)
local label=text(make,{
Name="description",
LayoutOrder=2,
Size=UDim2.fromScale(1,0),
AutomaticSize=Enum.AutomaticSize.Y,
Text=description,
TextTransparency=if arriving then 1 else DESCRIPTION_TRANSPARENCY,
TextSize=DESCRIPTION_SIZE,
TextWrapped=true,
TextTruncate=Enum.TextTruncate.AtEnd,
TextYAlignment=Enum.TextYAlignment.Top,
make("UISizeConstraint",{MaxSize=Vector2.new(math.huge,DESCRIPTION_LINES*DESCRIPTION_LINE)}),
Parent=notes,
})
estimated=lines*DESCRIPTION_LINE
refresh()
arrive(label,arriving,DESCRIPTION_TRANSPARENCY)
end

refresh()
if script.features then
showFeatures(script.features,false)
end
if script.description then
describe(script.description,false)
end



local fetchedFor=script
contentScope:thread(task.spawn(function()
local found=props.onDetails(fetchedFor)
if not found or current~=fetchedFor then
return
end
if found.author and found.author~=shownAuthor then

motion.play(originLabel,"contentOut",{TextTransparency=1})
task.wait(motion.presets.contentOut.duration)
if current~=fetchedFor then
return
end
originLabel.Text=origin(found.author)
originLabel.Visible=true
motion.play(originLabel,"contentIn",{TextTransparency=0.45})
end
if found.features then
showFeatures(found.features,true)
end
if found.description then
describe(found.description,true)
end
end))
end

local function show(script)
current=script
running=false
status:set("")
runLabel:set(RUN)
fill(script)


root.Position=UDim2.fromOffset(0,RISE)
motion.play(root,"promptRise",{Position=UDim2.new()},motion.presets.contentOut.duration)
end

return{
instance=root,
height=height,
show=show,
}
end

return{
new=scriptPrompt,
}end function __ROSCRIPTS_MODULES.E()local v=__ROSCRIPTS_MODULES.cache.E if not v then v={c=__modImpl()}__ROSCRIPTS_MODULES.cache.E=v end return v.c end end do local function __modImpl()





















local Context=__ROSCRIPTS_MODULES.h()
local icons=__ROSCRIPTS_MODULES.A()
local palette=__ROSCRIPTS_MODULES.y()
















local EDGE=36

local SCROLLED=8

local NUDGE=88
local CHEVRON=14

local MARGIN=20

local BRIGHT=Color3.fromRGB(255,255,255)
local DIM=Color3.fromRGB(110,110,110)
local GLYPH_TRANSPARENCY=0.2


local PANEL_DARK=Color3.fromRGB(10,10,10)

local function scrollHint(context,scroller,container,props)
local create,motion,scope=context.create,context.motion,context.scope

local sides=props.sides or 0

local function fade(bottom)
local edgeFrame=create("Frame",{
AnchorPoint=Vector2.new(0,if bottom then 1 else 0),
Position=if bottom then UDim2.new(0,sides,1,0)else UDim2.fromOffset(0,props.top or 0),
Size=if bottom then UDim2.new(1,-sides*2,0,0)else UDim2.fromScale(1,0),
BackgroundColor3=PANEL_DARK,
BorderSizePixel=0,
ZIndex=5,
create("UIGradient",{
Rotation=90,
Transparency=if bottom then NumberSequence.new(1,0)else NumberSequence.new(0,1),
}),
Parent=container,
})
return edgeFrame
end

local edge=fade(true)
local topEdge=fade(false)


local chevron=create("ImageButton",{
AnchorPoint=Vector2.new(0.5,0.5),
Position=UDim2.new(0.5,0,1,-MARGIN/2),
Size=UDim2.fromOffset(CHEVRON+16,MARGIN),
BackgroundTransparency=1,
Image="",
Visible=false,
ZIndex=6,
Parent=container,
})
local glyph=create("ImageLabel",{
AnchorPoint=Vector2.new(0.5,0.5),
Position=UDim2.fromScale(0.5,0.5),
Size=UDim2.fromOffset(CHEVRON,CHEVRON),
BackgroundTransparency=1,
Image=icons.asset("chevron"),
ImageColor3=DIM,
ImageTransparency=GLYPH_TRANSPARENCY,
Rotation=180,
ScaleType=Enum.ScaleType.Fit,
Parent=chevron,
})

local breath=nil
local function breathing(active)
if active==(breath~=nil)then
return
end
if breath then
breath:Cancel()
breath=nil
end
if active then
glyph.ImageColor3=DIM
breath=motion.play(glyph,"scrollHint",{ImageColor3=BRIGHT})
end
end
scope:add("scrollHint",function()
breathing(false)
end)


local hinting=false
local hideTimer=nil
local function showHint(shown)
if hideTimer then
pcall(task.cancel,hideTimer)
hideTimer=nil
end
if shown then
chevron.Visible=true
glyph.ImageTransparency=1
motion.play(glyph,"scrollEdge",{ImageTransparency=GLYPH_TRANSPARENCY})
breathing(true)
else
motion.play(glyph,"scrollEdge",{ImageTransparency=1})
hideTimer=task.delay(motion.presets.scrollEdge.duration,function()
hideTimer=nil
if not hinting then
chevron.Visible=false
breathing(false)
end
end)
end
end
scope:add("scrollHint.timer",function()
if hideTimer then
pcall(task.cancel,hideTimer)
end
end)

local function remaining()
return scroller.AbsoluteCanvasSize.Y-scroller.AbsoluteWindowSize.Y-scroller.CanvasPosition.Y
end

local shownEdge=nil
local shownTop=nil
local function update()
local below=remaining()>2
if below~=shownEdge then
shownEdge=below
motion.play(edge,"scrollEdge",{Size=UDim2.new(1,-sides*2,0,if below then EDGE else 0)})
end

local above=scroller.CanvasPosition.Y>2
if above~=shownTop then
shownTop=above
motion.play(topEdge,"scrollEdge",{Size=UDim2.new(1,0,0,if above then EDGE else 0)})
end

local hint=below and not props.learned()
if hint~=hinting then
hinting=hint
showHint(hint)
end
end

scope:connection(scroller:GetPropertyChangedSignal("CanvasPosition"):Connect(function()
if scroller.CanvasPosition.Y>SCROLLED and not props.learned()then
props.learn()
end
update()
end))
scope:connection(scroller:GetPropertyChangedSignal("AbsoluteCanvasSize"):Connect(update))
scope:connection(scroller:GetPropertyChangedSignal("AbsoluteWindowSize"):Connect(update))



local shade=props.shade
if shade then
local function paint(frame,from,to)
frame.BackgroundColor3=palette.white
frame:FindFirstChildOfClass("UIGradient").Color=ColorSequence.new(shade(from),shade(to))
end
local function recolour()
local top=container.AbsolutePosition.Y+(props.top or 0)
local bottom=container.AbsolutePosition.Y+container.AbsoluteSize.Y
paint(edge,bottom-EDGE,bottom)
paint(topEdge,top,top+EDGE)
end
scope:connection(container:GetPropertyChangedSignal("AbsolutePosition"):Connect(recolour))
scope:connection(container:GetPropertyChangedSignal("AbsoluteSize"):Connect(recolour))
recolour()
end

scope:connection(chevron.Activated:Connect(function()
local target=scroller.CanvasPosition.Y+math.min(NUDGE,remaining())
motion.play(scroller,"scrollNudge",{CanvasPosition=Vector2.new(0,target)})
end))

update()
end

return scrollHint end function __ROSCRIPTS_MODULES.F()local v=__ROSCRIPTS_MODULES.cache.F if not v then v={c=__modImpl()}__ROSCRIPTS_MODULES.cache.F=v end return v.c end end do local function __modImpl()









local Context=__ROSCRIPTS_MODULES.h()
local State=__ROSCRIPTS_MODULES.c()
local icons=__ROSCRIPTS_MODULES.A()
local palette=__ROSCRIPTS_MODULES.y()


















local HEIGHT=44
local STATUS_TRANSPARENCY=0.55
local SPINNER_TRANSPARENCY=0.2

local function searchField(context,props)
local create,motion,scope=context.create,context.motion,context.scope

local box=create("TextBox",{
AnchorPoint=Vector2.new(0,0.5),
Position=UDim2.new(0,46,0.5,0),
Size=UDim2.new(1,-140,0,20),
BackgroundTransparency=1,
ClearTextOnFocus=false,
ClipsDescendants=true,
Text="",
PlaceholderText=props.placeholder,
PlaceholderColor3=palette.placeholder,
TextColor3=palette.white,
TextSize=18,
TextXAlignment=Enum.TextXAlignment.Left,
FontFace=palette.font,
})

scope:connection(box.FocusLost:Connect(function(submitted)
if submitted then
props.onSubmit(box.Text)
end
end))
scope:connection(box:GetPropertyChangedSignal("Text"):Connect(function()
props.onChanged(box.Text)
end))


local spinner=create("Frame",{
AnchorPoint=Vector2.new(1,0.5),
Position=UDim2.new(1,-18,0.5,0),
Size=UDim2.fromOffset(16,16),
BackgroundTransparency=1,
Visible=false,
create("UICorner",{CornerRadius=palette.radiusPill}),
create("UIStroke",{
Color=palette.white,
Thickness=2,
Transparency=SPINNER_TRANSPARENCY,
create("UIGradient",{
Transparency=NumberSequence.new({
NumberSequenceKeypoint.new(0,0),
NumberSequenceKeypoint.new(0.5,0.3),
NumberSequenceKeypoint.new(0.51,1),
NumberSequenceKeypoint.new(1,1),
}),
}),
}),
})



local timers={}
local function toggle(instance,target,property,rest,shown,after)
local pending=timers[instance]
if pending then
pcall(task.cancel,pending)
timers[instance]=nil
end
if shown then
if not instance.Visible then
target[property]=1
instance.Visible=true
end
motion.play(target,"contentIn",{[property]=rest})
return
end
if not instance.Visible then
return
end
motion.play(target,"contentOut",{[property]=1})
timers[instance]=task.delay(motion.presets.contentOut.duration,function()
timers[instance]=nil
instance.Visible=false
if after then
after()
end
end)
end
scope:add("fieldTimers",function()
for _,pending in timers do
pcall(task.cancel,pending)
end
end)


local spin=nil
local function stopSpinning()
if spin then
spin:Cancel()
spin=nil
end
end
local spinnerStroke=spinner:FindFirstChildOfClass("UIStroke")
local function busyChanged(busy)
if busy and not spin then
spinner.Rotation=0
spin=motion.play(spinner,"spinner",{Rotation=360})
end
toggle(spinner,spinnerStroke,"Transparency",SPINNER_TRANSPARENCY,busy,stopSpinning)
end
busyChanged(props.busy:get())
scope:connection(props.busy.changed:connect(busyChanged))
scope:add("spinner",stopSpinning)

local frame=create("Frame",{
Position=UDim2.fromOffset(20,20),
Size=UDim2.new(1,-40,0,HEIGHT),
BackgroundColor3=palette.white,
BackgroundTransparency=0.94,
BorderSizePixel=0,
create("UICorner",{CornerRadius=palette.radiusPill}),
create("UIStroke",{Color=palette.white,Transparency=0.88}),
create("ImageLabel",{
AnchorPoint=Vector2.new(0,0.5),
Position=UDim2.new(0,17,0.5,0),
Size=UDim2.fromOffset(16,16),
BackgroundTransparency=1,
Image=icons.asset("search"),
ImageTransparency=0.3,
ScaleType=Enum.ScaleType.Fit,
}),
box,
spinner,
})

local status=create("TextLabel",{
AnchorPoint=Vector2.new(1,0.5),
Position=UDim2.new(1,-18,0.5,0),
AutomaticSize=Enum.AutomaticSize.X,
Size=UDim2.fromOffset(0,14),
BackgroundTransparency=1,
Text=props.status:get(),
TextColor3=palette.white,
TextTransparency=STATUS_TRANSPARENCY,
TextSize=14,
FontFace=palette.font,
Visible=false,
Parent=frame,
})


local function statusChanged()
local text=props.status:get()
local shown=not props.busy:get()and text~=""
if shown then
status.Text=text
end
toggle(status,status,"TextTransparency",STATUS_TRANSPARENCY,shown)
end
statusChanged()
scope:connection(props.status.changed:connect(statusChanged))
scope:connection(props.busy.changed:connect(statusChanged))

return{
instance=frame,
text=function()
return box.Text
end,
setText=function(text)
box.Text=text
end,
release=function()
box:ReleaseFocus()
end,
}
end

return searchField end function __ROSCRIPTS_MODULES.G()local v=__ROSCRIPTS_MODULES.cache.G if not v then v={c=__modImpl()}__ROSCRIPTS_MODULES.cache.G=v end return v.c end end do local function __modImpl()











local Context=__ROSCRIPTS_MODULES.h()
local State=__ROSCRIPTS_MODULES.c()
local palette=__ROSCRIPTS_MODULES.y()







local ROW_HEIGHT=56
local ROW_GAP=2


local SWEEP=NumberSequence.new({
NumberSequenceKeypoint.new(0,0.6),
NumberSequenceKeypoint.new(0.5,0),
NumberSequenceKeypoint.new(1,0.6),
})


local function sweeper(context)
local motion=context.motion
local gradients={}
local tweens={}

local function setActive(active)
for _,tween in tweens do
tween:Cancel()
end
table.clear(tweens)

if not active then
return
end
for _,gradient in gradients do
gradient.Offset=Vector2.new(-1,0)
local tween=motion.play(gradient,"skeletonSweep",{Offset=Vector2.new(1,0)})
if tween then
table.insert(tweens,tween)
end
end
end

context.scope:add("skeleton",function()
setActive(false)
end)

return gradients,setActive
end

local function rows(context,count)
local create=context.create
local gradients,setActive=sweeper(context)

local function bar(position,size,transparency,radius)
local gradient=create("UIGradient",{Transparency=SWEEP,Offset=Vector2.new(-1,0)})
table.insert(gradients,gradient)
return create("Frame",{
Position=position,
Size=size,
BackgroundColor3=palette.white,
BackgroundTransparency=transparency,
BorderSizePixel=0,
create("UICorner",{CornerRadius=radius}),
gradient,
})
end

local root=create("Frame",{
Size=UDim2.new(1,0,0,count*(ROW_HEIGHT+ROW_GAP)),
BackgroundTransparency=1,
create("UIListLayout",{SortOrder=Enum.SortOrder.LayoutOrder,Padding=UDim.new(0,ROW_GAP)}),
})

for index=1,count do
create("Frame",{
LayoutOrder=index,
Size=UDim2.new(1,0,0,ROW_HEIGHT),
BackgroundTransparency=1,

bar(UDim2.new(0,10,0.5,-19),UDim2.fromOffset(68,38),0.92,UDim.new(0,8)),

bar(UDim2.fromOffset(90,12),UDim2.fromOffset(150-index*20,12),0.9,palette.radiusPill),
bar(UDim2.fromOffset(90,33),UDim2.fromOffset(230-index*15,10),0.94,palette.radiusPill),
Parent=root,
})
end

return{
instance=root,
setActive=setActive,
}
end




local function cards(context,count,gap,width)
local create=context.create
local gradients,setActive=sweeper(context)

local function bar(parent,props)
local gradient=create("UIGradient",{Transparency=SWEEP,Offset=Vector2.new(-1,0)})
table.insert(gradients,gradient)
props.BackgroundColor3=palette.white
props.BorderSizePixel=0
props.Parent=parent
table.insert(props,gradient)
return create("Frame",props)
end

local root=create("Frame",{
Size=UDim2.fromScale(1,1),
BackgroundTransparency=1,
create("UIListLayout",{
FillDirection=Enum.FillDirection.Horizontal,
Padding=UDim.new(0,gap),
SortOrder=Enum.SortOrder.LayoutOrder,
}),
})

for index=1,count do
local card=create("Frame",{
LayoutOrder=index,
Size=if width
then function(use)
return UDim2.new(0,use(width),1,0)
end
else UDim2.new(1/count,-math.ceil(gap*(count-1)/count),1,0),
BackgroundColor3=palette.white,
BackgroundTransparency=0.96,
BorderSizePixel=0,
create("UICorner",{CornerRadius=UDim.new(0,22)}),
Parent=root,
})

bar(card,{
Position=UDim2.fromOffset(8,8),
Size=UDim2.new(1,-16,1,0),
BackgroundTransparency=0.92,
create("UICorner",{CornerRadius=UDim.new(0,14)}),
create("UIAspectRatioConstraint",{AspectRatio=1.7777777777777777,DominantAxis=Enum.DominantAxis.Width}),
})
bar(card,{
Position=UDim2.new(0,14,1,-46),
Size=UDim2.new(0.7,0,0,12),
BackgroundTransparency=0.9,
create("UICorner",{CornerRadius=palette.radiusPill}),
})
bar(card,{
Position=UDim2.new(0,14,1,-26),
Size=UDim2.new(0.45,0,0,10),
BackgroundTransparency=0.94,
create("UICorner",{CornerRadius=palette.radiusPill}),
})
end

return{
instance=root,
setActive=setActive,
}
end

return{
rows=rows,
cards=cards,
}end function __ROSCRIPTS_MODULES.H()local v=__ROSCRIPTS_MODULES.cache.H if not v then v={c=__modImpl()}__ROSCRIPTS_MODULES.cache.H=v end return v.c end end do local function __modImpl()






















local Context=__ROSCRIPTS_MODULES.h()
local Create=__ROSCRIPTS_MODULES.d()
local Fade=__ROSCRIPTS_MODULES.i()
local Fit=__ROSCRIPTS_MODULES.m()
local interactive=__ROSCRIPTS_MODULES.z()
local Sources=__ROSCRIPTS_MODULES.t()
local State=__ROSCRIPTS_MODULES.c()
local icons=__ROSCRIPTS_MODULES.A()
local palette=__ROSCRIPTS_MODULES.y()
local pillButton=__ROSCRIPTS_MODULES.B()
local scriptTile=__ROSCRIPTS_MODULES.D()
local scriptPrompt=__ROSCRIPTS_MODULES.E()
local scrollHint=__ROSCRIPTS_MODULES.F()
local searchField=__ROSCRIPTS_MODULES.G()
local skeleton=__ROSCRIPTS_MODULES.H()

















































local function listed(names)
if#names<=1 then
return names[1]or""
end
return`{table.concat(names,", ",1,#names-1)} and {names[#names]}`
end

local FEATURE="scriptSearch"

local SCROLL_LEARNED="interface.scrollLearned"


local INSET=20
local FIELD=44
local BODY_TOP=INSET+FIELD
local GAP=16
local LABEL=22
local SECTION_GAP=18
local BOTTOM=20
local LINE=36
local CREDIT=18
local ROW_STEP=scriptTile.rowHeight+2
local ROW_INSET=12
local PICKS=scriptTile.pickHeight
local PICK_COUNT=3
local PICK_GAP=10

local WIDE_PICKS=480
local NARROW_ACROSS=2.3
local DESIGN_WIDTH=550
local DIVIDER=25
local PREVIEW_ROWS=2
local MESSAGE=190
local MORE_VISIBLE=4
local SKELETON_ROWS=3



local STAGGER=0.03
local STAGGER_STEPS=5

local CASCADE="Cascade"


local SUGGEST_DELAY=0.2

local FORGET_REST=0.6
local FORGET_HOVERED=0.15

local DIMMED=0.45

local function trim(text)
return(string.gsub(text,"^%s*(.-)%s*$","%1"))
end


local function rowContext(context,rowScope)
return Context.within(context,rowScope)
end

local function scriptSearch(context,options)
local create,motion,scope=context.create,context.motion,context.scope
local features=context.features
local settings=options
local function one()
return 1
end
local scale=settings.scale or one
local productName=settings.name
local siteNames=settings.sites
local credit=settings.credit
local panelWidth=settings.width

local pickWidth=State.computed(scope,function(use)
local width=if panelWidth then use(panelWidth)else DESIGN_WIDTH
local inner=width-INSET*2
local across=if width>=WIDE_PICKS then PICK_COUNT else NARROW_ACROSS
return math.floor((inner-PICK_GAP*(PICK_COUNT-1))/across)
end)


local phase=State.value(scope,"idle")
local picks=State.value(scope,{})
local pickGame=State.value(scope,nil)

local pickUniversal=State.value(scope,false)
local picksLoading=State.value(scope,false)
local recents=State.value(scope,{})
local suggestions=State.value(scope,{})

local suggestedFor=State.value(scope,"")
local preview=State.value(scope,{})


local previewLoading=State.value(scope,false)
local results=State.value(scope,{})
local message=State.value(scope,{title="",body=""})
local busy=State.value(scope,false)





local threads={}
scope:add("requests",function()
for thread in threads do
pcall(task.cancel,thread)
end
table.clear(threads)
end)

local function track(thread)
if thread and coroutine.status(thread)~="dead"then
threads[thread]=true
end
end

local function async(work)
local thread=nil
thread=task.spawn(function()
work()
if thread then
threads[thread]=nil
end
end)
track(thread)
end

local generation=0
local function nextGeneration()
generation+=1
return generation
end

local debounce=nil
local function cancelDebounce()
if debounce then
threads[debounce]=nil
pcall(task.cancel,debounce)
debounce=nil
end
end

local function available()
if features:status(FEATURE)=="running"then
return true,nil
end
return false,features:reason(FEATURE)
end

local function call(command,...)
local ok,result=features:invoke(`{FEATURE}.{command}`,...)
return ok,result
end

local function run(script)
local ok,ran,reason=features:invoke(`{FEATURE}.run`,script.id)
if not ok then
return false,tostring(ran)
end
return ran==true,reason
end

local function refreshRecents()
local ok,list=call("recents")
recents:set(if ok and type(list)=="table"then list else{})
end



local field
local openPrompt
local commit

local function showUnavailable(reason)
message:set({
title="Script search isn't available",
body=if reason then`{productName} can't search here: {reason}.`else`{productName} can't search on this executor.`,
})
phase:set("message")
end

local function changed(text)
local query=trim(text)
cancelDebounce()

local ok,reason=available()
if not ok then
showUnavailable(reason)
return
end

if query==""then
nextGeneration()
busy:set(false)
previewLoading:set(false)
refreshRecents()
phase:set("idle")
return
end

local current=nextGeneration()
busy:set(true)
preview:set({})
previewLoading:set(true)
phase:set("typing")

debounce=task.delay(SUGGEST_DELAY,function()
debounce=nil
local answered,reply=call("suggest",query)
if current~=generation then
return
end
busy:set(false)
previewLoading:set(false)
if answered and type(reply)=="table"then
suggestedFor:set(query)
suggestions:set(reply.queries)
preview:set(reply.scripts)
end
end)
track(debounce)
end

function commit(text)
local query=trim(text)
if query==""then
return
end
cancelDebounce()
previewLoading:set(false)

local ok,reason=available()
if not ok then
showUnavailable(reason)
return
end

local current=nextGeneration()
busy:set(true)
phase:set("loading")

async(function()
local answered,reply=call("search",query)
if current~=generation then
return
end
busy:set(false)
refreshRecents()

if not answered or type(reply)~="table"then
message:set({
title="Search failed",
body=tostring(reply),
action={
text="Try again",
run=function()
commit(query)
end,
},
})
phase:set("message")
elseif#reply.scripts==0 and#reply.failed>=#siteNames then
message:set({
title=if#siteNames==1 then`Couldn't reach {siteNames[1]}`else"Couldn't reach any script site",
body=if#siteNames==1 then`{siteNames[1]} didn't answer.`else`{listed(siteNames)} all failed to answer.`,
action={
text="Try again",
run=function()
commit(query)
end,
},
})
phase:set("message")
elseif#reply.scripts==0 then
message:set({
title=`Nothing for “{query}”`,
body="Try the experience's name, or fewer words.",
})
phase:set("message")
else
results:set(reply.scripts)
phase:set("results")
end
end)
end





local placed=nil

local function searchFor(query)

placed=if field.text()~=query then query else nil
field.setText(query)
field.release()
commit(query)
end



local LABEL_TRANSPARENCY=0.5



local function sectionLabel(text,order,visible)
local source=if type(text)=="function"then State.computed(scope,text)else nil

local label=create("TextLabel",{
LayoutOrder=order,
Size=UDim2.new(1,0,0,LABEL),
BackgroundTransparency=1,
Text=if source then source:get()else text,
TextColor3=palette.white,
TextTransparency=LABEL_TRANSPARENCY,
TextSize=14,
TextXAlignment=Enum.TextXAlignment.Left,
TextYAlignment=Enum.TextYAlignment.Top,
FontFace=palette.font,
Visible=visible,
create("UIPadding",{PaddingLeft=UDim.new(0,INSET+6)}),
})

if source then
local swap=nil
scope:connection(source.changed:connect(function(current)
if swap then
threads[swap]=nil
pcall(task.cancel,swap)
end
motion.play(label,"contentOut",{TextTransparency=1})
local timer=task.delay(motion.presets.contentOut.duration,function()
swap=nil
label.Text=current
motion.play(label,"contentIn",{TextTransparency=LABEL_TRANSPARENCY})
end)
swap=timer
track(timer)
end))
end

return label
end


local function container(frame)
frame:SetAttribute(CASCADE,true)
return frame
end



local function cascadeUnits(frame,into)
local units=into or{}
local children={}
for index,child in frame:GetChildren()do
if child:IsA("GuiObject")and child.Visible then
table.insert(children,{child=child,index=index})
end
end
table.sort(children,function(a,b)
if a.child.LayoutOrder~=b.child.LayoutOrder then
return a.child.LayoutOrder<b.child.LayoutOrder
end
return a.index<b.index
end)
for _,entry in children do
if entry.child:GetAttribute(CASCADE)then
cascadeUnits(entry.child,units)
else
table.insert(units,entry.child)
end
end
return units
end


local function view(top)
return container(create("Frame",{
Position=UDim2.fromOffset(0,BODY_TOP),
Size=UDim2.new(1,0,1,-BODY_TOP),
BackgroundTransparency=1,
Visible=false,
create("UIListLayout",{SortOrder=Enum.SortOrder.LayoutOrder}),
create("UIPadding",{PaddingTop=UDim.new(0,top)}),
}))
end



local function rowBlock(order,height,inset,spacing,visible)
return container(create("Frame",{
LayoutOrder=order,
Size=height,
BackgroundTransparency=1,
Visible=visible,
create("UIPadding",{PaddingLeft=UDim.new(0,inset),PaddingRight=UDim.new(0,inset)}),

if spacing then create("UIListLayout",{SortOrder=Enum.SortOrder.LayoutOrder,Padding=UDim.new(0,spacing)})else nil,
}))
end

local function spacer(order,height,visible)
return create("Frame",{
LayoutOrder=order,
Size=UDim2.new(1,0,0,height),
BackgroundTransparency=1,
Visible=visible,
})
end




local laidOut=State.value(scope,math.huge)





local function giving(owner,measure)
local held=nil
return function(use)
local height=measure(use,use(laidOut)-BODY_TOP)
if use(phase)==owner or held==nil then
held=height
end
return UDim2.new(1,0,0,held)
end
end




local function lineButton(rowCreate,props)
local button=rowCreate("TextButton",{
Size=UDim2.new(1,0,0,LINE-2),
Text="",
AutoButtonColor=false,
BackgroundColor3=palette.white,
BackgroundTransparency=1,
BorderSizePixel=0,
On={Activated=props.onActivate},
rowCreate("UICorner",{CornerRadius=UDim.new(0,12)}),
rowCreate("TextLabel",{
AnchorPoint=Vector2.new(0,0.5),
Position=UDim2.new(0,if props.icon then 54 else 14,0.5,0),
Size=UDim2.new(1,if props.icon then-100 else-60,0,16),
BackgroundTransparency=1,
RichText=true,
Text=props.text,
TextColor3=palette.white,
TextTransparency=0.2,
TextSize=16,
TextTruncate=Enum.TextTruncate.AtEnd,
TextXAlignment=Enum.TextXAlignment.Left,
FontFace=palette.font,
}),
})

if props.icon then
rowCreate("ImageLabel",{
AnchorPoint=Vector2.new(0,0.5),
Position=UDim2.new(0,25,0.5,0),
Size=UDim2.fromOffset(16,16),
BackgroundTransparency=1,
Image=icons.asset("search"),
ImageTransparency=0.6,
ScaleType=Enum.ScaleType.Fit,
Parent=button,
})
end
if props.trailing then
props.trailing.Parent=button
end

return button
end

local function hoverable(rowScope,button)
rowScope:connection(button.MouseEnter:Connect(function()
if button.Interactable then
motion.play(button,"rowHover",{BackgroundTransparency=0.95})
end
end))
rowScope:connection(button.MouseLeave:Connect(function()
if button.Interactable then
motion.play(button,"rowHover",{BackgroundTransparency=1})
end
end))
end


local function entrance(instance,index)
local group=Fade.capture(motion,instance)
group:set(false)
group:to(true,"contentIn",(math.min(index,STAGGER_STEPS)-1)*STAGGER)
end



local function standIn(placeholder,loading)
local group=Fade.capture(motion,placeholder)
local timer=nil

local function follow(active)
if timer then
threads[timer]=nil
pcall(task.cancel,timer)
timer=nil
end
if active then
group:set(true)
placeholder.Visible=true
return
end
group:to(false,"contentOut")
local hide=task.delay(motion.presets.contentOut.duration,function()
timer=nil
if not loading:get()then
placeholder.Visible=false
end
end)
timer=hide
track(hide)
end

placeholder.Visible=loading:get()
scope:connection(loading.changed:connect(follow))
end

local function escape(text)
return(
string.gsub(text,"[<>&\"']",{
["<"]="&lt;",
[">"]="&gt;",
["&"]="&amp;",
['"']="&quot;",
["'"]="&apos;",
})
)
end



local function highlight(suggestion,typed)
local at,finish=string.find(string.lower(suggestion),string.lower(typed),1,true)
if not at or typed==""then
return`<font transparency="{DIMMED}">{escape(suggestion)}</font>`
end
local before=string.sub(suggestion,1,at-1)
local match=string.sub(suggestion,at,finish)
local after=string.sub(suggestion,(finish)+1)
return`<font transparency="{DIMMED}">{escape(before)}</font>{escape(match)}<font transparency="{DIMMED}">{escape(after)}</font>`
end

local query=State.value(scope,"")



local idle=view(GAP)

sectionLabel(
function(use)
if use(pickUniversal)then
return"Top universal"
end
local name=use(pickGame)
return if name then`For {name}`else"For this experience"
end,
1,
function(use)
return#use(picks)>0 or use(picksLoading)
end
).Parent=
idle

local hasPicks=function(use)
return#use(picks)>0 or use(picksLoading)
end

local pickArea=create("Frame",{
LayoutOrder=2,
Size=UDim2.new(1,0,0,PICKS),
BackgroundTransparency=1,
Visible=hasPicks,
create("UIPadding",{PaddingLeft=UDim.new(0,INSET),PaddingRight=UDim.new(0,INSET)}),
Parent=idle,
})
container(pickArea)

local pickSkeleton=skeleton.cards(context,PICK_COUNT,PICK_GAP,pickWidth)
pickSkeleton.instance.Parent=pickArea
standIn(pickSkeleton.instance,picksLoading)


local shownPicks=State.computed(scope,function(use)
local all=use(picks)
return table.move(all,1,math.min(#all,PICK_COUNT),1,{})
end)



pickSkeleton.instance.ClipsDescendants=true
local pickGrid=create("ScrollingFrame",{
Size=UDim2.fromScale(1,1),
ClipsDescendants=true,
CanvasSize=function(use)
local count=math.max(#use(shownPicks),1)
return UDim2.fromOffset(count*use(pickWidth)+(count-1)*PICK_GAP,0)
end,
BackgroundTransparency=1,
BorderSizePixel=0,
ScrollingDirection=Enum.ScrollingDirection.X,
ScrollBarThickness=0,
ElasticBehavior=Enum.ElasticBehavior.Never,
create("UIListLayout",{
FillDirection=Enum.FillDirection.Horizontal,
Padding=UDim.new(0,PICK_GAP),
SortOrder=Enum.SortOrder.LayoutOrder,
}),
Parent=pickArea,
})
container(pickGrid)
container(pickSkeleton.instance)

State.list(scope,shownPicks,function(script)
return script.id
end,function(item,index,rowScope)
local tile=scriptTile.pick(rowContext(context,rowScope),{script=item:get(),onSelect=openPrompt})
State.bind(rowScope,tile,"Size",function(use)
return UDim2.fromOffset(use(pickWidth),PICKS)
end)
State.bind(rowScope,tile,"LayoutOrder",index)
tile.Parent=pickGrid
entrance(tile,index:get())
end)

spacer(3,SECTION_GAP,function(use)
return hasPicks(use)and#use(recents)>0
end).Parent=idle

sectionLabel("Recent",4,function(use)
return#use(recents)>0
end).Parent=idle

local recentBlock=rowBlock(5,function(use)
return UDim2.new(1,0,0,#use(recents)*LINE)
end,12,2,nil)
recentBlock.Parent=idle

State.list(scope,recents,function(recent)
return string.lower(recent)
end,function(item,index,rowScope)
local rowCreate=Create.new(rowScope)
local recent=item:get()

local forget=rowCreate("TextButton",{
AnchorPoint=Vector2.new(1,0.5),
Position=UDim2.new(1,-8,0.5,0),
Size=UDim2.fromOffset(26,26),
BackgroundTransparency=1,
Text="×",
TextColor3=palette.white,
TextTransparency=FORGET_REST,
TextSize=22,
FontFace=palette.font,
On={
Activated=function()
call("forget",recent)
refreshRecents()
end,
},
})
rowScope:connection(forget.MouseEnter:Connect(function()
if forget.Interactable then
motion.play(forget,"pillHover",{TextTransparency=FORGET_HOVERED})
end
end))
rowScope:connection(forget.MouseLeave:Connect(function()
if forget.Interactable then
motion.play(forget,"pillHover",{TextTransparency=FORGET_REST})
end
end))

local button=lineButton(rowCreate,{
text=escape(recent),
onActivate=function()
searchFor(recent)
end,
trailing=forget,
})
hoverable(rowScope,button)
State.bind(rowScope,button,"LayoutOrder",index)
button.Parent=recentBlock
entrance(button,index:get())
end)

if credit then
spacer(6,SECTION_GAP,true).Parent=idle
end

create("TextLabel",{
LayoutOrder=7,
Size=UDim2.new(1,0,0,if credit then CREDIT else LINE),
BackgroundTransparency=1,
Text=credit or`Search {listed(siteNames)} at once.`,
TextColor3=palette.white,
TextTransparency=if credit then 0.65 else 0.5,
TextSize=if credit then 13 else 15,
TextXAlignment=Enum.TextXAlignment.Left,
TextYAlignment=Enum.TextYAlignment.Top,
FontFace=palette.font,
Visible=function(use)
return credit~=nil or(not hasPicks(use)and#use(recents)==0)
end,
create("UIPadding",{PaddingLeft=UDim.new(0,INSET+6)}),
Parent=idle,
})



local typing=view(8)


local suggestionList=State.computed(scope,function(use)
local typed=trim(use(query))
local lowered=string.lower(typed)
local list={typed}





local answered=string.lower(use(suggestedFor))
if answered==""or string.sub(lowered,1,#answered)~=answered then
return list
end
for _,suggestion in use(suggestions)do
local candidate=string.lower(suggestion)
if candidate~=lowered and string.find(candidate,lowered,1,true)and#list<4 then
table.insert(list,suggestion)
end
end
return list
end)

local suggestionBlock=rowBlock(1,function(use)
return UDim2.new(1,0,0,#use(suggestionList)*LINE)
end,12,2,nil)
suggestionBlock.Parent=typing

State.list(scope,suggestionList,function(suggestion)
return string.lower(suggestion)
end,function(item,index,rowScope)
local rowCreate=Create.new(rowScope)
local button=lineButton(rowCreate,{
text=function(use)
return highlight(use(item),trim(use(query)))
end,
onActivate=function()
searchFor(item:get())
end,
icon=true,
})
hoverable(rowScope,button)
State.bind(rowScope,button,"LayoutOrder",index)
button.Parent=suggestionBlock
entrance(button,index:get())
end)

local hasPreview=function(use)
return#use(preview)>0 or use(previewLoading)
end

create("Frame",{
LayoutOrder=2,
Size=UDim2.new(1,0,0,DIVIDER),
BackgroundTransparency=1,
Visible=hasPreview,
create("Frame",{
AnchorPoint=Vector2.new(0.5,0.5),
Position=UDim2.fromScale(0.5,0.5),
Size=UDim2.new(1,-(INSET+6)*2,0,1),
BackgroundColor3=palette.white,
BackgroundTransparency=0.92,
BorderSizePixel=0,
}),
Parent=typing,
})

sectionLabel("Scripts",3,hasPreview).Parent=typing


local previewArea=create("Frame",{
LayoutOrder=4,
Size=function(use)
local rows=if use(previewLoading)then PREVIEW_ROWS else#use(preview)
return UDim2.new(1,0,0,rows*ROW_STEP)
end,
Visible=hasPreview,
BackgroundTransparency=1,
Parent=typing,
})
container(previewArea)

local previewBlock=rowBlock(0,UDim2.fromScale(1,1),12,2,nil)
previewBlock.Parent=previewArea

local previewSkeleton=skeleton.rows(context,PREVIEW_ROWS)
create("UIPadding",{PaddingLeft=UDim.new(0,12),PaddingRight=UDim.new(0,12),Parent=previewSkeleton.instance})
previewSkeleton.instance.Parent=previewArea
container(previewSkeleton.instance)
standIn(previewSkeleton.instance,previewLoading)

State.list(scope,preview,function(script)
return script.id
end,function(item,index,rowScope)
local tile=scriptTile.row(rowContext(context,rowScope),{script=item:get(),onSelect=openPrompt})
State.bind(rowScope,tile,"LayoutOrder",index)
tile.Parent=previewBlock
entrance(tile,index:get())
end)



local loading=view(GAP)
local loadingSkeleton=skeleton.rows(context,SKELETON_ROWS)
create("UIPadding",{PaddingLeft=UDim.new(0,12),PaddingRight=UDim.new(0,12),Parent=loadingSkeleton.instance})
loadingSkeleton.instance.Parent=loading
container(loadingSkeleton.instance)



local resultsView=view(GAP)

local best=State.computed(scope,function(use)
local list=use(results)
return if list[1]then{list[1]}else{}
end)
local more=State.computed(scope,function(use)
local list=use(results)
return table.move(list,2,#list,1,{})
end)
local hasMore=function(use)
return#use(more)>0
end

sectionLabel("Best match",1,nil).Parent=resultsView

local bestBlock=rowBlock(2,UDim2.new(1,0,0,scriptTile.featureHeight),INSET,nil,nil)
bestBlock.Parent=resultsView

State.list(scope,best,function(script)
return script.id
end,function(item,_index,rowScope)
local card=scriptTile.feature(rowContext(context,rowScope),{script=item:get(),onSelect=openPrompt})
card.Parent=bestBlock
entrance(card,1)
end)

spacer(3,SECTION_GAP,hasMore).Parent=resultsView
sectionLabel("More",4,hasMore).Parent=resultsView








local moreArea=create("Frame",{
LayoutOrder=5,
Size=giving("results",function(use,body)
local full=math.min(#use(more),MORE_VISIBLE)*ROW_STEP+BOTTOM
return math.clamp(body-GAP-LABEL-scriptTile.featureHeight-SECTION_GAP-LABEL,0,full)
end),
Visible=hasMore,
BackgroundTransparency=1,
Parent=resultsView,
})
container(moreArea)





local radius=palette.radiusPanel.Offset
local clearance=Fit.clearance(radius,ROW_INSET)
local moreBody=create("Frame",{
Position=UDim2.fromOffset(0,-radius),
Size=UDim2.new(1,0,1,radius-clearance),
BackgroundTransparency=1,
Parent=moreArea,
})
container(moreBody)

local moreList=create("ScrollingFrame",{
Position=UDim2.fromOffset(0,radius),
Size=UDim2.new(1,0,1,-radius),
BackgroundTransparency=1,
BorderSizePixel=0,
AutomaticCanvasSize=Enum.AutomaticSize.Y,
CanvasSize=UDim2.new(),
ScrollingDirection=Enum.ScrollingDirection.Y,
ScrollBarThickness=3,
ScrollBarImageColor3=palette.white,
ScrollBarImageTransparency=0.8,
create("UIListLayout",{SortOrder=Enum.SortOrder.LayoutOrder,Padding=UDim.new(0,2)}),

create("UIPadding",{
PaddingLeft=UDim.new(0,ROW_INSET),
PaddingRight=UDim.new(0,ROW_INSET),
PaddingBottom=UDim.new(0,BOTTOM-clearance),
}),
Parent=moreBody,
})
container(moreList)


scope:connection(results.changed:connect(function()
moreList.CanvasPosition=Vector2.zero
end))

context.settings:define({
id=SCROLL_LEARNED,
label="Scrolling learned",
category="Interface",
kind="boolean",
default=false,
hidden=true,
})

scrollHint(context,moreList,moreBody,{
top=radius,
sides=ROW_INSET,


shade=function(y)
local panelBottom=resultsView.AbsolutePosition.Y+resultsView.AbsoluteSize.Y
return palette.panelShade(panelBottom-y,resultsView.AbsoluteSize.Y+BODY_TOP)
end,
learned=function()
return context.settings:get(SCROLL_LEARNED)==true
end,
learn=function()
context.settings:set(SCROLL_LEARNED,true)
end,
})

State.list(scope,more,function(script)
return script.id
end,function(item,index,rowScope)
local tile=scriptTile.row(rowContext(context,rowScope),{script=item:get(),onSelect=openPrompt})
State.bind(rowScope,tile,"LayoutOrder",index)
tile.Parent=moreList

entrance(tile,index:get()+1)
end)



local messageView=create("Frame",{
Position=UDim2.fromOffset(0,BODY_TOP),
Size=UDim2.new(1,0,0,MESSAGE),
BackgroundTransparency=1,
Visible=false,
create("UIListLayout",{
HorizontalAlignment=Enum.HorizontalAlignment.Center,
VerticalAlignment=Enum.VerticalAlignment.Center,
Padding=UDim.new(0,8),
SortOrder=Enum.SortOrder.LayoutOrder,
}),
create("TextLabel",{
LayoutOrder=1,
AutomaticSize=Enum.AutomaticSize.X,
Size=UDim2.fromOffset(0,22),
BackgroundTransparency=1,
Text=function(use)
return use(message).title
end,
TextColor3=palette.white,
TextSize=20,
FontFace=palette.fontStrong,
}),
create("TextLabel",{
LayoutOrder=2,
Size=UDim2.fromOffset(420,0),
AutomaticSize=Enum.AutomaticSize.Y,
BackgroundTransparency=1,
Text=function(use)
return use(message).body
end,
TextColor3=palette.white,
TextTransparency=0.4,
TextSize=15,
TextWrapped=true,
FontFace=palette.font,
}),
})


local actionScope=nil
scope:connection(message.changed:connect(function(current)
if actionScope then
actionScope:destroy()
actionScope=nil
end

local action=current.action
if not action then
return
end

actionScope=scope:child("messageAction")
local actionContext=rowContext(context,actionScope)
local holder=actionContext.create("Frame",{
LayoutOrder=3,
AutomaticSize=Enum.AutomaticSize.X,
Size=UDim2.fromOffset(0,42),
BackgroundTransparency=1,
create("UIPadding",{PaddingTop=UDim.new(0,6)}),
})
local pill=pillButton(actionContext,{text=action.text,onActivate=action.run})
pill.Parent=holder
holder.Parent=messageView
end))



local fieldStatus=State.computed(scope,function(use)
if use(phase)~="results"then
return""
end
local count=#use(results)
return if count==1 then"1 result"else`{count} results`
end)

field=searchField(context,{
placeholder=settings.placeholder or"Search scripts",
status=fieldStatus,
busy=busy,
onChanged=function(text)
query:set(text)
if text==placed then
placed=nil
return
end
placed=nil
changed(text)
end,
onSubmit=commit,
})




local promptReturn="idle"

local prompt=scriptPrompt.new(context,{
onRun=run,
onDetails=function(script)
local ok,found=features:invoke(`{FEATURE}.details`,script.id)
return if ok then found else nil
end,
onClose=function()
if phase:get()=="prompt"then
phase:set(promptReturn)
end
end,
scale=scale,
showSource=#siteNames>1,
})

local promptView=container(create("Frame",{
Size=UDim2.fromScale(1,1),
BackgroundTransparency=1,
Visible=false,
prompt.instance,
}))

function openPrompt(script)
local current=phase:get()
if current~="prompt"then
promptReturn=current
end
field.release()
prompt.show(script)
phase:set("prompt")
end

local root=create("Frame",{
Size=UDim2.fromScale(1,1),
BackgroundTransparency=1,
field.instance,
idle,
typing,
loading,
resultsView,
messageView,
promptView,
})


local function measureRoot()
local height=root.AbsoluteSize.Y/scale()
if height>0 then
laidOut:set(height)
end
end
scope:connection(root:GetPropertyChangedSignal("AbsoluteSize"):Connect(measureRoot))
measureRoot()

local views={
idle=idle,
typing=typing,
loading=loading,
results=resultsView,
message=messageView,
prompt=promptView,
}


local fieldFade=Fade.capture(motion,field.instance,nil,scope)
local fieldTimer=nil



local fades={}
for name,frame in views do
fades[name]=Fade.capture(motion,frame,nil,scope)
end




local leaving={}

local function show(current,previous)
local pending=leaving[current]
if pending then
leaving[current]=nil
threads[pending]=nil
pcall(task.cancel,pending)
end

if not previous or previous==current then
for name,frame in views do
frame.Visible=name==current
end
field.instance.Visible=current~="prompt"
return
end

if fieldTimer then
threads[fieldTimer]=nil
pcall(task.cancel,fieldTimer)
fieldTimer=nil
end
if current=="prompt"then
interactive(field.instance,false)
fieldFade:to(false,"contentOut")
local timer=task.delay(motion.presets.contentOut.duration,function()
fieldTimer=nil
if phase:get()=="prompt"then
field.instance.Visible=false
end
end)
fieldTimer=timer
track(timer)
elseif previous=="prompt"then
fieldFade:set(false)
interactive(field.instance,true)
field.instance.Visible=true
fieldFade:to(true,"contentIn",motion.presets.contentOut.duration)
end

local outgoing=previous
interactive(views[outgoing],false)
fades[outgoing]:to(false,"contentOut")
local timer=task.delay(motion.presets.contentOut.duration,function()
leaving[outgoing]=nil
if phase:get()~=outgoing then
views[outgoing].Visible=false
end
end)
leaving[outgoing]=timer
track(timer)



local incoming=fades[current]
incoming:set(false)
interactive(views[current],true)
views[current].Visible=true
incoming:cascade(cascadeUnits(views[current]),"contentIn",motion.presets.contentOut.duration,STAGGER,STAGGER_STEPS)
end
show(phase:get(),nil)
scope:connection(phase.changed:connect(show))


local function sweep()
local current=phase:get()
loadingSkeleton.setActive(current=="loading")
previewSkeleton.setActive(current=="typing"and previewLoading:get())
pickSkeleton.setActive(current=="idle"and picksLoading:get())
end
sweep()
scope:connection(phase.changed:connect(sweep))
scope:connection(previewLoading.changed:connect(sweep))
scope:connection(picksLoading.changed:connect(sweep))

local height=State.computed(scope,function(use)
local current=use(phase)
local body

if current=="idle"then
local showingPicks,recentCount=hasPicks(use),#use(recents)
body=GAP+BOTTOM
if showingPicks then
body+=LABEL+PICKS
end
if showingPicks and recentCount>0 then
body+=SECTION_GAP
end
if recentCount>0 then
body+=LABEL+recentCount*LINE
end
if credit then
body+=SECTION_GAP+CREDIT
elseif not showingPicks and recentCount==0 then
body+=LINE
end
elseif current=="typing"then
local previewCount=if use(previewLoading)then PREVIEW_ROWS else#use(preview)
body=8+#use(suggestionList)*LINE+BOTTOM
if previewCount>0 then
body+=DIVIDER+LABEL+previewCount*ROW_STEP
end
elseif current=="loading"then
body=GAP+SKELETON_ROWS*ROW_STEP+BOTTOM
elseif current=="results"then
local moreCount=#use(more)

body=GAP+LABEL+scriptTile.featureHeight+BOTTOM
if moreCount>0 then
body+=SECTION_GAP+LABEL+math.min(moreCount,MORE_VISIBLE)*ROW_STEP
end
elseif current=="prompt"then
return use(prompt.height)
else
body=MESSAGE
end

return BODY_TOP+body
end)





local minimumHeight=State.computed(scope,function(use)
local full=use(height)
local moreCount=#use(more)
if use(phase)~="results"or moreCount==0 then
return full
end
return full-(math.min(moreCount,MORE_VISIBLE)-1)*ROW_STEP
end)

local picksLoaded=false

local function activate()
local ok,reason=available()
if not ok then
showUnavailable(reason)
return
end


if phase:get()=="message"and trim(query:get())==""then
phase:set("idle")
end

refreshRecents()

if picksLoaded then
return
end
picksLoaded=true
picksLoading:set(true)

async(function()
local answered,reply=call("picks")
if answered and type(reply)=="table"then
pickGame:set(reply.game)
pickUniversal:set(reply.universal==true)
picks:set(reply.scripts)
else

picksLoaded=false
end
picksLoading:set(false)
end)
end

local rootFade=Fade.capture(motion,root,nil,scope)

local function reveal(delay)
rootFade:set(false)
local units={field.instance}
cascadeUnits(views[phase:get()],units)
rootFade:cascade(units,"contentIn",delay,STAGGER,STAGGER_STEPS)
end

local function submit(text)
field.setText(text)
commit(text)
end

local function choose(index)
local list=if#results:get()>0 then results:get()else picks:get()
local script=list[index]
if script then
openPrompt(script)
end
end

return{
content=root,
height=height,
minimumHeight=minimumHeight,
reveal=reveal,
activate=activate,
submit=submit,
choose=choose,
phase=phase,
}
end

return scriptSearch end function __ROSCRIPTS_MODULES.I()local v=__ROSCRIPTS_MODULES.cache.I if not v then v={c=__modImpl()}__ROSCRIPTS_MODULES.cache.I=v end return v.c end end do local function __modImpl()









local Context=__ROSCRIPTS_MODULES.h()
local palette=__ROSCRIPTS_MODULES.y()










local function surface(context,frame,options)
local create=context.create

create("UICorner",{
CornerRadius=options.radius,
Parent=frame,
})

create("UIGradient",{
Color=options.fill,
Rotation=options.fillRotation,
Parent=frame,
})

create("UIShadow",{
BlurRadius=UDim.new(0,options.shadowBlur),
Transparency=palette.shadowTransparency,
Offset=UDim2.fromOffset(0,5),
Parent=frame,
})

create("UIStroke",{
Color=palette.white,
Transparency=options.rimTransparency or 0.8,
Parent=frame,
create("UIGradient",{
Transparency=palette.sheen,
Rotation=options.sheenRotation,
}),
})
end

return surface end function __ROSCRIPTS_MODULES.J()local v=__ROSCRIPTS_MODULES.cache.J if not v then v={c=__modImpl()}__ROSCRIPTS_MODULES.cache.J=v end return v.c end end end






















local Capabilities=__ROSCRIPTS_MODULES.a()
local Context=__ROSCRIPTS_MODULES.h()
local Create=__ROSCRIPTS_MODULES.d()
local Fade=__ROSCRIPTS_MODULES.i()
local Feedback=__ROSCRIPTS_MODULES.e()
local FileSystem=__ROSCRIPTS_MODULES.l()
local Fit=__ROSCRIPTS_MODULES.m()
local Hooks=__ROSCRIPTS_MODULES.n()
local Log=__ROSCRIPTS_MODULES.k()
local Motion=__ROSCRIPTS_MODULES.g()
local Registry=__ROSCRIPTS_MODULES.o()
local Scheduler=__ROSCRIPTS_MODULES.p()
local Scope=__ROSCRIPTS_MODULES.q()
local Services=__ROSCRIPTS_MODULES.r()
local Settings=__ROSCRIPTS_MODULES.s()
local Signal=__ROSCRIPTS_MODULES.b()
local Sources=__ROSCRIPTS_MODULES.t()
local finder=__ROSCRIPTS_MODULES.x()
local State=__ROSCRIPTS_MODULES.c()
local palette=__ROSCRIPTS_MODULES.y()
local scriptSearch=__ROSCRIPTS_MODULES.I()
local surface=__ROSCRIPTS_MODULES.J()
































local ROOT_FOLDER="RoScripts"
local SETTINGS_FILE="settings.json"
local SETTINGS_FLUSH_SECONDS=2



local DESIGN_WIDTH=Fit.designWidth
local NARROWEST=400

local MARGIN=16


local LEAST_ROOM=300

local DEFAULT_HEIGHT=220

local PILL=Vector2.new(140,44)
local PILL_RADIUS=20
local PANEL_RADIUS=35
local SURFACE_SPAN=0.45
local LANDED=0.02
local SCROLL_BAR_TRANSPARENCY=0.8
local EDGE=36
local CONTENT_INSET=12
local CLEARANCE=Fit.clearance(PANEL_RADIUS,CONTENT_INSET)

local DRAG_THRESHOLD=4

local FEATURE="scriptSearch"

local function candidates(capabilities,services)
local list={}
local ok,hidden=capabilities:call("gethui")
if ok and typeof(hidden)=="Instance"then
table.insert(list,hidden)
end
if services.coreGui then
table.insert(list,services.coreGui)
end
local players=services.players
local localPlayer=players and players.LocalPlayer
local playerGui=localPlayer and localPlayer:FindFirstChildOfClass("PlayerGui")
if playerGui then
table.insert(list,playerGui)
end
return list
end

local function place(gui,parent,capabilities,services)
local list=candidates(capabilities,services)
if parent then
list={parent}
end
for _,candidate in ipairs(list)do
local ok=pcall(function()
gui.Parent=candidate
end)
if ok then
return true
end
end
return false
end



local function fitting(display,top)
local across=display.X-MARGIN*2
local down=display.Y-top-MARGIN*2
local width=math.clamp(across,NARROWEST,DESIGN_WIDTH)
local scale=math.min(1,across/width,down/LEAST_ROOM)
return math.floor(width),math.max(scale,0.25)
end

local function new(options)
local opts=options or{}
local notify=opts.notify
local track=opts.track

local function tell(title,body)
if notify then
pcall(notify,title,body)
end
end
local function count(name)
if track then
pcall(track,name)
end
end



local logger=Log.new({level="warn"})
local capabilities=Capabilities.probe()
local root=Scope.new("roscripts",function(source,message)
logger:warn(`%s: %s`,source,message)
end)
local services=Services.build(capabilities)

local filesystem=FileSystem.new({
capabilities=capabilities,
root=ROOT_FOLDER,
logger=logger:child("filesystem"),
})
local store=Settings.new({
filesystem=filesystem,
path=SETTINGS_FILE,
logger=logger:child("settings"),
})

local runService=services.runService
local scheduler=Scheduler.new({
heartbeat=if runService then runService.Heartbeat else nil,
render=if runService then runService.RenderStepped else nil,
logger=logger:child("scheduler"),
})
local hooks=Hooks.new({
environment=capabilities.env,
logger=logger:child("hooks"),
})
local events=Signal.new("events",function(_,message)
logger:warn(`event listener failed: %s`,message)
end)

local registry=Registry.new({
scope=root,
settings=store,
scheduler=scheduler,
capabilities=capabilities,
filesystem=filesystem,
hooks=hooks,
services=services,
logger=logger:child("feature"),
events=events,
})

local roscripts=Sources.roscripts
registry:register((finder.build({
sites={
{name=Sources.names.roscripts,url=roscripts.search,parse=roscripts.parse},
},
universal={
{url=roscripts.universal,parse=roscripts.parse},
},
client=opts.client,
onScriptError=function(title,err)
tell(`{title} stopped with an error`,err)
end,
description="Search RoScripts.",
})))

store:load()
scheduler:scoped(root):every("settings.flush",SETTINGS_FLUSH_SECONDS,function()
store:flush()
end)
registry:startAll()
scheduler:start()

root:add("scheduler",function()
scheduler:stop()
end)
root:add("hooks",function()
hooks:uninstallAll()
end)
root:add("settings",function()
store:flush()
end)

local features={
subscribe=function(_,name,handler)
return events:connect(function(event,...)
if event==name then
handler(...)
end
end)
end,
invoke=function(_,path,...)
if path==`{FEATURE}.search`then
count("roscripts_search")
elseif path==`{FEATURE}.run`then
count("roscripts_run")
local results=table.pack(registry:invoke(path,...))
if not results[1]then
tell("Unable to run script",tostring(results[2]))
elseif results[2]~=true then
tell("Unable to run script",tostring(results[3]or"no reason given"))
end
return table.unpack(results,1,results.n)
end
return registry:invoke(path,...)
end,
status=function(_,id)
return registry:status(id)
end,
reason=function(_,id)
return registry:reason(id)
end,
}



local scope=root:child("interface")
local create=Create.new(scope)
local context={
scope=scope,
create=create,
motion=Motion.new({scope=scope,tweenService=services.tweenService}),
feedback=Feedback.new({scope=scope,create=create}),
features=features,
settings=store,
input=services.userInputService,
scheduler=scheduler,
}
local motion=context.motion

local gui=create("ScreenGui",{
Name="RoScripts",
ScreenInsets=Enum.ScreenInsets.None,
IgnoreGuiInset=true,
ResetOnSpawn=false,
ZIndexBehavior=Enum.ZIndexBehavior.Sibling,
DisplayOrder=opts.displayOrder or 10000,
})



local viewport=opts.viewport
local display=create("Frame",{
Name="Display",
Size=if viewport then UDim2.fromOffset(viewport.X,viewport.Y)else UDim2.fromScale(1,1),
BackgroundTransparency=1,
ClipsDescendants=viewport~=nil,
Parent=gui,
})


local uiScale=create("UIScale",{Scale=1})
local canvas=create("Frame",{
Name="Canvas",
Size=UDim2.fromScale(1,1),
BackgroundTransparency=1,
uiScale,
Parent=display,
})
context.feedback.folder.Parent=canvas

local currentScale=1
local function scale()
return currentScale
end


local function topInset()
if viewport then
return 0
end
return math.max(0,-gui.AbsolutePosition.Y)
end

local function displaySize()
return if viewport then viewport else display.AbsoluteSize
end



local frame=create("Frame",{
Name="Panel",
Visible=false,
ZIndex=2,
Size=UDim2.fromOffset(DESIGN_WIDTH,DEFAULT_HEIGHT),
BackgroundColor3=palette.white,
BorderSizePixel=0,
ClipsDescendants=true,
Parent=canvas,
})
surface(context,frame,{
fill=palette.panelFill,
fillRotation=palette.panelFillRotation,
sheenRotation=90,
radius=palette.radiusPanel,
shadowBlur=20,
})



local grip=create("Frame",{
Name="Grip",
Size=UDim2.fromScale(1,1),
BackgroundTransparency=1,
Active=false,
Parent=frame,
})

local view=create("Frame",{
Size=UDim2.fromOffset(DESIGN_WIDTH,DEFAULT_HEIGHT),
BackgroundTransparency=1,
Parent=frame,
})
local stage=create("ScrollingFrame",{
Size=UDim2.fromScale(1,1),
CanvasSize=UDim2.new(1,0,0,DEFAULT_HEIGHT),
BackgroundTransparency=1,
BorderSizePixel=0,
ScrollingDirection=Enum.ScrollingDirection.Y,
ScrollingEnabled=false,
ScrollBarThickness=3,
ScrollBarImageColor3=palette.white,
ScrollBarImageTransparency=1,
Parent=view,
})
local edgeGradient=create("UIGradient",{
Rotation=90,
Transparency=NumberSequence.new(1,0),
})
local edge=create("Frame",{
AnchorPoint=Vector2.new(0,1),
Size=UDim2.new(1,-CONTENT_INSET*2,0,EDGE),
ZIndex=2,
BackgroundColor3=palette.white,
BackgroundTransparency=1,
BorderSizePixel=0,
edgeGradient,
Parent=frame,
})

local corner=frame:FindFirstChildOfClass("UICorner")
local shell=Fade.capture(motion,frame,{stage,edge})
local progress=create("NumberValue",{Value=0})
local height=create("NumberValue",{Value=DEFAULT_HEIGHT})
local edgeAmount=create("NumberValue",{Value=0})
local heightTween=nil
local edgeShown=false
local shellLevel=nil
local screenLevel=nil

local offset=Vector2.zero
local opened=false
local closing=false




local panelWidth=State.value(scope,DESIGN_WIDTH)
local search=scriptSearch(context,{
placeholder="Search RoScripts.io",
name="RoScripts",
sites={"RoScripts"},
credit="Scripts from roscripts.io",
scale=scale,
width=panelWidth,
})
local content=search.content
content.Parent=stage
content.Position=UDim2.new()
local screenFade=Fade.capture(motion,content,nil,scope)

local function paintEdge()
edge.BackgroundTransparency=1-edgeAmount.Value*(screenLevel or 0)
end

local function updateEdge()
local below=stage.AbsoluteCanvasSize.Y-stage.AbsoluteWindowSize.Y-stage.CanvasPosition.Y
local shown=stage.ScrollingEnabled and below>1
if shown~=edgeShown then
edgeShown=shown
motion.play(edgeAmount,"scrollEdge",{Value=if shown then 1 else 0})
end
end

local function layout()
local size=displaySize()
local top=topInset()
local width,s=fitting(size,top)
if panelWidth:get()~=width then
panelWidth:set(width)
end
if s~=currentScale then
currentScale=s
uiScale.Scale=s
end


local logical=Vector2.new(size.X/s,size.Y/s)
canvas.Size=UDim2.fromOffset(math.ceil(logical.X),math.ceil(logical.Y))
local topLogical=top/s

local room=math.floor(logical.Y-topLogical-MARGIN*2)
local target=search.height:get()
local targetShown,laidOut=Fit.panel(target,search.minimumHeight:get(),room)
local shown=math.min(math.round(height.Value),room)
local full=Vector2.new(width,shown)


local centre=Vector2.new((logical.X-full.X)/2,topLogical+(logical.Y-topLogical-full.Y)/2)
local minX,maxX=MARGIN,math.max(MARGIN,logical.X-MARGIN-full.X)
local minY,maxY=topLogical+MARGIN,math.max(topLogical+MARGIN,logical.Y-MARGIN-full.Y)
local placed=centre+offset
local finish=Vector2.new(math.round(math.clamp(placed.X,minX,maxX)),math.round(math.clamp(placed.Y,minY,maxY)))

local t=progress.Value
local pillPosition=finish+(full-PILL)/2
local exactPosition=pillPosition:Lerp(finish,t)
local exactSize=PILL:Lerp(full,t)
local position=Vector2.new(math.round(exactPosition.X),math.round(exactPosition.Y))
local rect=Vector2.new(math.round(exactSize.X),math.round(exactSize.Y))

frame.Position=UDim2.fromOffset(position.X,position.Y)
frame.Size=UDim2.fromOffset(rect.X,rect.Y)
view.Position=UDim2.fromOffset(finish.X-position.X,finish.Y-position.Y)
view.Size=UDim2.fromOffset(full.X,full.Y)

local scrolls=laidOut>targetShown
local clearance=if scrolls then CLEARANCE else 0
stage.Size=UDim2.new(1,0,1,-clearance)
stage.CanvasSize=UDim2.new(1,0,0,laidOut)
stage.ScrollingEnabled=scrolls
edge.Position=UDim2.new(0,CONTENT_INSET,1,-clearance)
edgeGradient.Color=ColorSequence.new(palette.panelShade(clearance+EDGE,shown),palette.panelShade(clearance,shown))

if corner then
corner.CornerRadius=UDim.new(0,PILL_RADIUS+(PANEL_RADIUS-PILL_RADIUS)*t)
end


local panelLevel=math.clamp(t/SURFACE_SPAN,0,1)
if panelLevel~=shellLevel then
shellLevel=panelLevel
shell:mix(panelLevel)
end
local level=math.clamp((t-SURFACE_SPAN)/(1-SURFACE_SPAN),0,1)
if level~=screenLevel then
screenLevel=level
screenFade:mix(level)
stage.ScrollBarImageTransparency=1-(1-SCROLL_BAR_TRANSPARENCY)*level
paintEdge()
end

updateEdge()
end

local function relayout()
if frame.Visible then
layout()
end
end

scope:connection(progress.Changed:Connect(function()
layout()
if closing and progress.Value<=LANDED then
closing=false
frame.Visible=false
end
end))
scope:connection(height.Changed:Connect(relayout))
scope:connection(edgeAmount.Changed:Connect(paintEdge))
scope:connection(stage:GetPropertyChangedSignal("CanvasPosition"):Connect(updateEdge))
scope:connection(display:GetPropertyChangedSignal("AbsoluteSize"):Connect(relayout))
scope:connection(gui:GetPropertyChangedSignal("AbsolutePosition"):Connect(relayout))
scope:connection(search.minimumHeight.changed:connect(relayout))
scope:connection(search.height.changed:connect(function(value)
if heightTween then
heightTween:Cancel()
heightTween=nil
end
if frame.Visible then
heightTween=motion.play(height,"panelResize",{Value=value})
else
height.Value=value
end
end))



local function open()
if opened then
return
end
opened=true
closing=false
count("roscripts_open")

if heightTween then
heightTween:Cancel()
heightTween=nil
end
height.Value=search.height:get()
if progress.Value<=LANDED then

offset=Vector2.zero
stage.CanvasPosition=Vector2.zero
end
frame.Visible=true
layout()
search.activate()
motion.play(progress,"panelMorph",{Value=1})
end

local function close()
if not opened then
return
end
opened=false
closing=true
motion.play(progress,"panelMorph",{Value=0})
end



local input=services.userInputService
if input then
local dragging=nil
local pressedAt=Vector2.zero
local pressedOffset=Vector2.zero
local moved=false

scope:connection(grip.InputBegan:Connect(function(object)
local kind=object.UserInputType
if kind~=Enum.UserInputType.MouseButton1 and kind~=Enum.UserInputType.Touch then
return
end
if not opened then
return
end
dragging=object
pressedAt=Vector2.new(object.Position.X,object.Position.Y)

local size=displaySize()
local logical=Vector2.new(size.X/currentScale,size.Y/currentScale)
local topLogical=topInset()/currentScale
local current=frame.AbsolutePosition-canvas.AbsolutePosition
local drawn=Vector2.new(current.X/currentScale,current.Y/currentScale)
local full=frame.AbsoluteSize/currentScale
local centre=Vector2.new((logical.X-full.X)/2,topLogical+(logical.Y-topLogical-full.Y)/2)
pressedOffset=drawn-centre
moved=false
end))

scope:connection(input.InputChanged:Connect(function(object)
if not dragging then
return
end
local kind=object.UserInputType
local follows=(kind==Enum.UserInputType.MouseMovement and dragging.UserInputType==Enum.UserInputType.MouseButton1)
or(kind==Enum.UserInputType.Touch and object==dragging)
if not follows then
return
end
local delta=Vector2.new(object.Position.X,object.Position.Y)-pressedAt
if not moved and delta.Magnitude<DRAG_THRESHOLD then
return
end
moved=true
offset=pressedOffset+delta/currentScale
layout()
end))

scope:connection(input.InputEnded:Connect(function(object)
if dragging and(object==dragging or object.UserInputType==dragging.UserInputType)then
dragging=nil

local size=displaySize()
local logical=Vector2.new(size.X/currentScale,size.Y/currentScale)
local topLogical=topInset()/currentScale
local current=frame.AbsolutePosition-canvas.AbsolutePosition
local drawn=Vector2.new(current.X/currentScale,current.Y/currentScale)
local full=frame.AbsoluteSize/currentScale
local centre=Vector2.new((logical.X-full.X)/2,topLogical+(logical.Y-topLogical-full.Y)/2)
if moved then
offset=drawn-centre
end
end
end))

scope:connection(input.InputBegan:Connect(function(object)
if object.KeyCode==Enum.KeyCode.Escape and opened then
close()
end
end))
end

if not place(gui,opts.parent,capabilities,services)then
logger:error("nowhere would accept the popout")
end
layout()



local destroyed=false
local handle={}

function handle.open(_)
if not destroyed then
open()
end
end
function handle.close(_)
if not destroyed then
close()
end
end
function handle.toggle(_)
if destroyed then
return
end
if opened then
close()
else
open()
end
end
function handle.isOpen(_)
return opened and not destroyed
end
function handle.destroy(_)
if destroyed then
return
end
destroyed=true
opened=false
registry:stopAll()
root:destroy()
end
function handle.submit(_,query)
search.submit(query)
end
function handle.choose(_,index)
search.choose(index)
end
function handle.phase(_)
return search.phase:get()
end
function handle.scale(_)
return currentScale
end

return handle
end

return{
new=new,
}