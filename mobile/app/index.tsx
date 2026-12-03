import {useState} from 'react';
import {ScrollView,View,Text,TextInput,Pressable,StyleSheet} from 'react-native';
import {sample,reviewReport} from '../review.mjs';
export default function Home(){
 const [raw,setRaw]=useState(''),[result,setResult]=useState<ReturnType<typeof reviewReport>|null>(null);
 const change=(v:string)=>{setRaw(v);setResult(null);};
 return <ScrollView contentContainerStyle={s.page} keyboardShouldPersistTaps="handled">
 <Text style={s.title}>Infrastructure posture</Text><Text style={s.copy}>Review a redacted Gate report offline. Imported statuses are reported claims, not live security verification or permission to act. Do not include credentials or personal data.</Text>
 <TextInput accessibilityLabel="Redacted Gate report JSON" placeholder="Paste report JSON" placeholderTextColor="#ada0c0" multiline maxLength={65536} autoCapitalize="none" autoCorrect={false} value={raw} onChangeText={change} style={s.input}/>
 <View style={s.row}><Pressable accessibilityRole="button" onPress={()=>change(sample)} style={s.button}><Text style={s.label}>Load synthetic example</Text></Pressable><Pressable accessibilityRole="button" onPress={()=>change('')} style={s.button}><Text style={s.label}>Clear input</Text></Pressable></View>
 <Pressable accessibilityRole="button" onPress={()=>setResult(reviewReport(raw))} style={s.primary}><Text style={s.label}>Review report</Text></Pressable>
 {result&&<View style={s.panel} accessibilityLiveRegion="polite">{result.status==='INVALID_REPORT'?<Text style={s.copy}>Invalid or unsupported report.</Text>:<><Text style={s.label}>{result.worlds.length} reported worlds</Text><Text style={s.copy}>{result.cycleCount} reported cycle entries · {result.problemCount} map problems</Text>{result.worlds.map(w=><View key={w.id} style={s.item}><Text style={s.label}>{w.id} · reported {w.reportedStatus}</Text><Text style={s.copy}>{w.blockers} blockers · {w.unverified} unverified · {w.unknown} unknown · {w.upstreamRisks} upstream risks</Text><Text style={s.copy}>{w.reportedProof} reported evidence references</Text></View>)}<Text style={s.copy}>Independent verification required. No authority granted.</Text></>}</View>}
 </ScrollView>;
}
const s=StyleSheet.create({page:{padding:22,gap:16,backgroundColor:'#130e20',flexGrow:1},title:{fontSize:27,fontWeight:'700',color:'#f3eaff'},copy:{fontSize:16,lineHeight:23,color:'#d1c4e5'},label:{fontSize:15,fontWeight:'600',color:'#f3eaff'},input:{minHeight:160,borderWidth:1,borderColor:'#77658d',borderRadius:10,padding:12,color:'#fff',textAlignVertical:'top'},row:{flexDirection:'row',flexWrap:'wrap',gap:8},button:{padding:12,borderWidth:1,borderColor:'#9278ad',borderRadius:10},primary:{padding:14,backgroundColor:'#513274',borderRadius:10},panel:{padding:16,gap:12,backgroundColor:'#261b3c',borderRadius:12},item:{borderTopWidth:1,borderColor:'#624c7a',paddingTop:12,gap:6}});
