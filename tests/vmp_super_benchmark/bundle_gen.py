"""Programmatic obfuscated JS VMP Super Mode bundle generator for AetherVault."""

from __future__ import annotations

import base64
import hashlib
import re
from typing import Dict, List

from vm_compiler import (
    BOOT_SEED_A,
    BOOT_SEED_B,
    CUSTOM_B64,
    OP_ADD32,
    OP_AND32,
    OP_BUF_CLR,
    OP_BUF_GET,
    OP_BUF_GET_U32BE,
    OP_BUF_LEN,
    OP_BUF_LOAD_ARG,
    OP_BUF_PUSH,
    OP_BUF_PUSH_BUF,
    OP_BUF_PUSH_U32BE,
    OP_BUF_SET,
    OP_BUF_SET_U32BE,
    OP_CALL,
    OP_CMP_EQ,
    OP_CMP_LT,
    OP_HALT,
    OP_IMUL32,
    OP_JMP,
    OP_JNZ,
    OP_JZ,
    OP_MOV_IMM,
    OP_MOV_REG,
    OP_OR32,
    OP_RET,
    OP_RET_BUF,
    OP_ROTL32,
    OP_SHL32,
    OP_SHR32,
    OP_SUB32,
    OP_WASM_M,
    OP_XOR32,
    compile_vmp_bytecode,
    custom_b64_encode,
    encrypt_bytecode,
)
from wasm_gen import ref_derive_seed

# Custom XOR key for the rotated string table
STR_POOL_XOR = 0x53
STR_POOL_ROT = 11

STRINGS: List[str] = [
    "/static/vmp_core.wasm",       # 0
    "/api/v2/bootstrap",           # 1
    "/api/v2/unlock",              # 2
    "/media/stream/",              # 3
    ".mp4",                        # 4
    "POST",                        # 5
    "application/json",            # 6
    "Content-Type",                # 7
    "X-Aether-Proof",              # 8
    "X-Aether-Sig",                # 9
    "X-Aether-Ver",                # 10
    "2.7-vmp",                     # 11
    "memory",                      # 12
    "_m",                          # 13
    "_k",                          # 14
    "canvas",                      # 15
    "2d",                          # 16
    "webgl",                       # 17
    "AetherVault#2026",            # 18
    "0123456789abcdef",            # 19
    CUSTOM_B64,                    # 20
    "clip_alpha",                  # 21
    "webdriver",                   # 22
    "[native code]",               # 23
    "status-log",                  # 24
    "catalog-grid",                # 25
    "custom-item-id",              # 26
    "unlock-btn",                  # 27
    "result-box",                  # 28
    "debugger",                    # 29
    "Content-Encoding",            # 30
    "GET",                         # 31
]


def _encode_pool_item(text: str) -> str:
    raw = bytes(b ^ STR_POOL_XOR for b in text.encode("utf-8"))
    return base64.b64encode(raw).decode("ascii")


def _build_string_pool_js() -> str:
    encoded = [_encode_pool_item(s) for s in STRINGS]
    n = len(encoded)
    # Rotate right by STR_POOL_ROT so runtime must rotate left by STR_POOL_ROT
    rotated = encoded[-STR_POOL_ROT:] + encoded[:-STR_POOL_ROT]
    arr_lit = ",".join(f'"{x}"' for x in rotated)
    return (
        f"const __P=[{arr_lit}];"
        f"(function(__a,__n){{for(let __i=0;__i<__n;__i++)"
        f"__a.push(__a.shift());}})(__P,{STR_POOL_ROT});"
        f"const __S=(__i)=>{{const __r=atob(__P[(__i^0)%({n})]);"
        f"const __u=new Uint8Array(__r.length);"
        f"for(let __j=0;__j<__r.length;__j++)"
        f"__u[__j]=__r.charCodeAt(__j)^{STR_POOL_XOR};"
        f"return new TextDecoder().decode(__u);}};"
    )


def _build_vm_cases_js() -> str:
    cases: List[str] = [
        f"case {OP_HALT}:__run=!1;break;",
        f"case {OP_MOV_IMM}:{{const __d=__u8();__R[__d]=__u32();break;}}",
        f"case {OP_MOV_REG}:{{const __d=__u8(),__s=__u8();__R[__d]=__R[__s];break;}}",
        (
            f"case {OP_ADD32}:{{const __d=__u8(),__a=__u8(),__b=__u8();"
            f"__R[__d]=(__R[__a]+__R[__b])>>>0;break;}}"
        ),
        (
            f"case {OP_SUB32}:{{const __d=__u8(),__a=__u8(),__b=__u8();"
            f"__R[__d]=(__R[__a]-__R[__b])>>>0;break;}}"
        ),
        (
            f"case {OP_XOR32}:{{const __d=__u8(),__a=__u8(),__b=__u8();"
            f"__R[__d]=(__R[__a]^__R[__b])>>>0;break;}}"
        ),
        (
            f"case {OP_AND32}:{{const __d=__u8(),__a=__u8(),__b=__u8();"
            f"__R[__d]=(__R[__a]&__R[__b])>>>0;break;}}"
        ),
        (
            f"case {OP_OR32}:{{const __d=__u8(),__a=__u8(),__b=__u8();"
            f"__R[__d]=(__R[__a]|__R[__b])>>>0;break;}}"
        ),
        (
            f"case {OP_SHL32}:{{const __d=__u8(),__a=__u8(),__b=__u8();"
            f"__R[__d]=(__R[__a]<<(__R[__b]&31))>>>0;break;}}"
        ),
        (
            f"case {OP_SHR32}:{{const __d=__u8(),__a=__u8(),__b=__u8();"
            f"__R[__d]=(__R[__a]>>>(__R[__b]&31))>>>0;break;}}"
        ),
        (
            f"case {OP_ROTL32}:{{const __d=__u8(),__a=__u8(),__b=__u8();"
            f"const __k=__R[__b]&31,__v=__R[__a];"
            f"__R[__d]=(__k?((__v<<__k)|(__v>>>(32-__k))):__v)>>>0;break;}}"
        ),
        (
            f"case {OP_IMUL32}:{{const __d=__u8(),__a=__u8(),__b=__u8();"
            f"__R[__d]=Math.imul(__R[__a],__R[__b])>>>0;break;}}"
        ),
        (
            f"case {OP_CMP_LT}:{{const __d=__u8(),__a=__u8(),__b=__u8();"
            f"__R[__d]=__R[__a]<__R[__b]?1:0;break;}}"
        ),
        (
            f"case {OP_CMP_EQ}:{{const __d=__u8(),__a=__u8(),__b=__u8();"
            f"__R[__d]=__R[__a]===__R[__b]?1:0;break;}}"
        ),
        f"case {OP_JMP}:{{__ip=__u16();break;}}",
        (
            f"case {OP_JZ}:{{const __s=__u8(),__t=__u16();"
            f"if(__R[__s]===0)__ip=__t;break;}}"
        ),
        (
            f"case {OP_JNZ}:{{const __s=__u8(),__t=__u16();"
            f"if(__R[__s]!==0)__ip=__t;break;}}"
        ),
        (
            f"case {OP_CALL}:{{const __t=__u16();"
            f"__cs.push(__ip);__ip=__t;break;}}"
        ),
        f"case {OP_RET}:{{__ip=__cs.pop();break;}}",
        (
            f"case {OP_WASM_M}:{{const __d=__u8(),__x=__u8(),__y=__u8(),__m=__u8();"
            f"__R[__d]=__wm(__R[__x]|0,__R[__y]|0,__R[__m]|0)>>>0;break;}}"
        ),
        f"case {OP_BUF_CLR}:{{__B[__u8()]=[];break;}}",
        (
            f"case {OP_BUF_LEN}:{{const __d=__u8(),__b=__u8();"
            f"__R[__d]=__B[__b].length>>>0;break;}}"
        ),
        (
            f"case {OP_BUF_GET}:{{const __d=__u8(),__b=__u8(),__i=__u8();"
            f"__R[__d]=__B[__b][__R[__i]]&255;break;}}"
        ),
        (
            f"case {OP_BUF_SET}:{{const __b=__u8(),__i=__u8(),__v=__u8();"
            f"__B[__b][__R[__i]]=__R[__v]&255;break;}}"
        ),
        (
            f"case {OP_BUF_PUSH}:{{const __b=__u8(),__v=__u8();"
            f"__B[__b].push(__R[__v]&255);break;}}"
        ),
        (
            f"case {OP_BUF_PUSH_U32BE}:{{const __b=__u8(),__v=__u8(),__x=__R[__v];"
            f"__B[__b].push((__x>>>24)&255,(__x>>>16)&255,(__x>>>8)&255,__x&255);"
            f"break;}}"
        ),
        (
            f"case {OP_BUF_GET_U32BE}:{{const __d=__u8(),__b=__u8(),__i=__u8();"
            f"const __p=__R[__i],__arr=__B[__b];"
            f"__R[__d]=((__arr[__p]<<24)|(__arr[__p+1]<<16)|"
            f"(__arr[__p+2]<<8)|__arr[__p+3])>>>0;break;}}"
        ),
        (
            f"case {OP_BUF_SET_U32BE}:{{const __b=__u8(),__i=__u8(),__v=__u8();"
            f"const __p=__R[__i],__x=__R[__v],__arr=__B[__b];"
            f"__arr[__p]=(__x>>>24)&255;__arr[__p+1]=(__x>>>16)&255;"
            f"__arr[__p+2]=(__x>>>8)&255;__arr[__p+3]=__x&255;break;}}"
        ),
        (
            f"case {OP_BUF_LOAD_ARG}:{{const __b=__u8(),__k=__u8();"
            f"__B[__b]=Array.from(__args[__k]);break;}}"
        ),
        (
            f"case {OP_BUF_PUSH_BUF}:{{const __bd=__u8(),__bs=__u8();"
            f"const __src=__B[__bs],__dst=__B[__bd];"
            f"for(let __z=0;__z<__src.length;__z++)__dst.push(__src[__z]);break;}}"
        ),
        f"case {OP_RET_BUF}:{{__out=Uint8Array.from(__B[__u8()]);break;}}",
    ]
    cases.sort(
        key=lambda c: hashlib.sha256(f"case:{c}".encode("utf-8")).digest()
    )
    return "".join(cases)


def _mangle_tokens(src: str) -> str:
    """Replace symbolic __NAME placeholders with deterministic hex-style names."""
    tokens = sorted(set(re.findall(r"__[A-Za-z0-9]+", src)))
    mapping: Dict[str, str] = {}
    used = set()
    for tok in tokens:
        nonce = 0
        while True:
            digest = hashlib.sha256(f"tok:{tok}:{nonce}".encode("utf-8")).digest()
            val = ((digest[0] << 8) | digest[1]) | 0x1000
            cand = f"_0x{val:04x}"
            if cand not in used:
                used.add(cand)
                mapping[tok] = cand
                break
            nonce += 1
    # Replace longest tokens first to avoid partial prefix matches
    for tok in sorted(tokens, key=len, reverse=True):
        src = src.replace(tok, mapping[tok])
    return src


def build_vmp_bundle_js() -> str:
    """Generate the complete obfuscated JS VMP Super Mode client bundle."""
    plain_bc = compile_vmp_bytecode()
    seed32 = ref_derive_seed(BOOT_SEED_A, BOOT_SEED_B)
    enc_bc = encrypt_bytecode(plain_bc, seed32)
    enc_bc_b64 = custom_b64_encode(enc_bc)

    pool_js = _build_string_pool_js()
    vm_cases_js = _build_vm_cases_js()

    # Clean template using __TOKEN identifiers that get deterministically mangled
    template = f"""
(function(){{
"use strict";
{pool_js}
const __ENC="{enc_bc_b64}";
const __TE=new TextEncoder();
const __TD=new TextDecoder();
const __OPQ=(__n)=>(((__n*__n+__n)&1)===0);

function __DECBC(__str,__alpha){{
  const __rev=new Int16Array(128).fill(-1);
  for(let __i=0;__i<__alpha.length;__i++)__rev[__alpha.charCodeAt(__i)]=__i;
  const __out=[];
  for(let __i=0;__i<__str.length;__i+=4){{
    const __c0=__rev[__str.charCodeAt(__i)]&63;
    const __c1=__rev[__str.charCodeAt(__i+1)]&63;
    const __ch2=__str.charCodeAt(__i+2);
    const __ch3=__str.charCodeAt(__i+3);
    const __c2=__ch2===61?0:(__rev[__ch2]&63);
    const __c3=__ch3===61?0:(__rev[__ch3]&63);
    const __v=(__c0<<18)|(__c1<<12)|(__c2<<6)|__c3;
    __out.push((__v>>>16)&255);
    if(__ch2!==61)__out.push((__v>>>8)&255);
    if(__ch3!==61)__out.push(__v&255);
  }}
  return Uint8Array.from(__out);
}}

function __GUARD(){{
  let __p=0;
  let __st=3;
  while(__st!==0){{
    switch(__st){{
      case 3:{{
        const __t0=performance.now();
        debugger;
        if((performance.now()-__t0)>300)__p^=0x5A;
        __st=__OPQ(7)?1:9;
        break;
      }}
      case 1:{{
        const __t1=performance.now();
        try{{(function(){{}}).constructor(__S(29))();}}catch(__e){{}}
        if((performance.now()-__t1)>300)__p^=0x44;
        __st=4;
        break;
      }}
      case 4:{{
        if(navigator[__S(22)]===!0)__p^=0xA5;
        __st=2;
        break;
      }}
      case 2:{{
        const __fn=Function.prototype.toString.call(document.createElement);
        if(__fn.indexOf(__S(23))<0)__p^=0x33;
        __st=0;
        break;
      }}
      default:{{__st=0;break;}}
    }}
  }}
  return __p>>>0;
}}

function __FP(__wm){{
  let __acc=0x811C9DC5>>>0;
  const __feed=(__txt)=>{{
    const __b=__TE.encode(String(__txt||""));
    for(let __i=0;__i<__b.length;__i++){{
      __acc=__wm(__acc|0,(__b[__i]|(__i<<8))|0,(__acc+__i)&7)>>>0;
    }}
  }};
  __feed(navigator.userAgent);
  __feed(navigator.hardwareConcurrency||4);
  __feed(screen.width+"x"+screen.height);
  try{{
    const __cv=document.createElement(__S(15));
    __cv.width=120;__cv.height=32;
    const __ctx=__cv.getContext(__S(16));
    if(__ctx){{
      __ctx.fillStyle="#182233";
      __ctx.fillRect(0,0,120,32);
      __ctx.fillStyle="#66e3ff";
      __ctx.font="14px monospace";
      __ctx.fillText(__S(18),6,20);
      __feed(__cv.toDataURL().slice(0,96));
    }}
  }}catch(__e){{}}
  try{{
    const __gc=document.createElement(__S(15));
    const __gl=__gc.getContext(__S(17));
    if(__gl){{
      __feed(__gl.getParameter(__gl.VENDOR));
      __feed(__gl.getParameter(__gl.RENDERER));
    }}
  }}catch(__e){{}}
  return __acc.toString(16).padStart(8,"0");
}}

function __VMEXEC(__code,__seed,__wm,__initRegs,__args){{
  const __R=new Uint32Array(32);
  for(const __k in __initRegs)__R[__k|0]=__initRegs[__k]>>>0;
  const __B=[[],[],[],[],[],[],[],[]];
  const __cs=[];
  let __ip=0,__run=!0,__out=new Uint8Array(0),__steps=0;
  const __u8=()=>{{
    const __m=(((__ip*73)^(__seed>>>((__ip&3)*8))^0xA5)&255);
    const __v=__code[__ip]^__m;
    __ip+=1;
    return __v&255;
  }};
  const __u16=()=>{{const __lo=__u8(),__hi=__u8();return __lo|(__hi<<8);}};
  const __u32=()=>{{
    const __b0=__u8(),__b1=__u8(),__b2=__u8(),__b3=__u8();
    return (__b0|(__b1<<8)|(__b2<<16)|(__b3<<24))>>>0;
  }};
  while(__run&&__ip<__code.length&&__steps<250000){{
    __steps+=1;
    const __op=__u8();
    switch(__op){{
      {vm_cases_js}
      default:{{__run=!1;break;}}
    }}
  }}
  return __out;
}}

let __STATE=null;

async function __BOOT(){{
  if(__STATE)return __STATE;
  const __resp=await fetch(__S(0));
  const __bytes=await __resp.arrayBuffer();
  const __inst=await WebAssembly.instantiate(__bytes,{{}});
  const __ex=__inst.instance.exports;
  const __wm=__ex[__S(13)];
  const __wk=__ex[__S(14)];
  const __poison=__GUARD();
  const __seed=__wk(({BOOT_SEED_A}^__poison)|0,{BOOT_SEED_B}|0)>>>0;
  const __code=__DECBC(__ENC,__S(20));
  const __fp=__FP(__wm);
  const __bootRes=await fetch(__S(1));
  const __bootJson=await __bootRes.json();
  __STATE={{
    __wm,__wk,__seed,__code,__fp,
    __nonce:__bootJson.nonce,
    __ts:__bootJson.server_ts,
    __items:__bootJson.items||[]
  }};
  return __STATE;
}}

async function __UNLOCK(__itemId){{
  const __st=await __BOOT();
  const __ts=Math.floor(Date.now()/1000);
  const __b64=__TE.encode(__S(20));
  const __hex=__TE.encode(__S(19));
  const __raw=__VMEXEC(
    __st.__code,__st.__seed,__st.__wm,
    {{0:0,1:__ts>>>0}},
    [
      __TE.encode(__itemId),
      __TE.encode(String(__ts)),
      __TE.encode(__st.__nonce),
      __TE.encode(__st.__fp),
      new Uint8Array(0),
      __b64,
      __hex
    ]
  );
  const __pair=__TD.decode(__raw).split(".");
  const __proof=__pair[0]||"";
  const __sig=__pair[1]||"";
  const __hdrs={{}};
  __hdrs[__S(7)]=__S(6);
  __hdrs[__S(8)]=__proof;
  __hdrs[__S(9)]=__sig;
  __hdrs[__S(10)]=__S(11);
  const __r=await fetch(__S(2),{{
    method:__S(5),
    headers:__hdrs,
    body:JSON.stringify({{
      item_id:__itemId,
      ts:__ts,
      nonce:__st.__nonce,
      fp_hash:__st.__fp
    }})
  }});
  if(!__r.ok)throw new Error("HTTP "+__r.status);
  const __data=await __r.json();
  const __h1=parseInt(__proof.slice(0,8),16)>>>0;
  const __h2=parseInt(__proof.slice(8,16),16)>>>0;
  const __ptBytes=__VMEXEC(
    __st.__code,__st.__seed,__st.__wm,
    {{0:1,1:__h1,2:__h2}},
    [
      __TE.encode(__data.ticket_cipher),
      __TE.encode(__st.__nonce),
      new Uint8Array(0),
      new Uint8Array(0),
      new Uint8Array(0),
      __b64,
      __hex
    ]
  );
  const __ticket=JSON.parse(__TD.decode(__ptBytes));
  const __mHdr={{}};
  __mHdr[__S(8)]=__proof;
  const __mr=await fetch(__S(3)+__ticket.token+__S(4),{{
    method:__S(31),
    headers:__mHdr
  }});
  const __mBuf=await __mr.arrayBuffer();
  return {{
    item_id:__itemId,
    title:__data.title,
    proof:__proof,
    sig:__sig,
    token:__ticket.token,
    secret_flag:__ticket.secret_flag,
    media_bytes:__mBuf.byteLength,
    media_status:__mr.status
  }};
}}

function __LOG(__msg){{
  const __el=document.getElementById(__S(24));
  if(__el)__el.textContent=__msg;
}}

function __RENDER(__res){{
  const __box=document.getElementById(__S(28));
  if(!__box)return;
  __box.textContent=JSON.stringify(__res,null,2);
}}

async function __MAIN(){{
  try{{
    __LOG("Initializing AetherVault VMP runtime...");
    const __st=await __BOOT();
    const __grid=document.getElementById(__S(25));
    if(__grid){{
      __grid.innerHTML="";
      for(const __it of __st.__items){{
        const __btn=document.createElement("button");
        __btn.className="clip-btn";
        __btn.textContent=__it.id+" — "+__it.title;
        __btn.onclick=async()=>{{
          __LOG("Unlocking "+__it.id+"...");
          try{{
            const __r=await __UNLOCK(__it.id);
            __LOG("Unlocked "+__it.id+" ("+__r.media_bytes+"B MP4)");
            __RENDER(__r);
          }}catch(__e){{__LOG("Unlock failed: "+__e.message);}}
        }};
        __grid.appendChild(__btn);
      }}
    }}
    const __go=document.getElementById(__S(27));
    const __inp=document.getElementById(__S(26));
    if(__go&&__inp){{
      __go.onclick=async()=>{{
        const __v=(__inp.value||"").trim();
        if(!__v)return!1;
        __LOG("Unlocking "+__v+"...");
        try{{
          const __r=await __UNLOCK(__v);
          __LOG("Unlocked "+__v+" ("+__r.media_bytes+"B MP4)");
          __RENDER(__r);
        }}catch(__e){{__LOG("Unlock failed: "+__e.message);}}
        return!0;
      }};
    }}
    const __first=await __UNLOCK(__S(21));
    __LOG("Ready — unlocked "+__first.item_id+" ("+__first.media_bytes+"B MP4)");
    __RENDER(__first);
  }}catch(__err){{
    __LOG("Runtime error: "+__err.message);
  }}
}}

window.addEventListener("DOMContentLoaded",__MAIN);
}})();
"""
    mangled = _mangle_tokens(template)
    # Compact newlines/indentation into dense single-block bundle
    lines = [ln.strip() for ln in mangled.splitlines() if ln.strip()]
    return "".join(lines)


if __name__ == "__main__":
    js = build_vmp_bundle_js()
    print(f"Generated vmp_super.bundle.js: {len(js)} bytes")
    print(js[:240] + "...")
