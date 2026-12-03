import { ImageResponse } from 'next/og';
export const size = {width:1200,height:630};
export const contentType='image/png';
export default function Image(){return new ImageResponse(<div style={{background:'#101b22',color:'#e7f0ef',width:'100%',height:'100%',display:'flex',flexDirection:'column',justifyContent:'center',padding:96,fontFamily:'sans-serif'}}><div style={{fontSize:34,color:'#8bdbc0'}}>pqready / open-source</div><div style={{fontSize:74,fontWeight:700,lineHeight:1.1,marginTop:36}}>Cryptography will change. Your codebase should be ready.</div><div style={{fontSize:30,color:'#9bb5b4',marginTop:36}}>Local-first discovery · Inventory · Migration planning</div></div>,size);}
