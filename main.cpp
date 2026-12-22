#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <cmath>
#include <cstdint>
#include <optional>
#include <windows.h>
#include <windowsx.h>
#include <gdiplus.h>
#include <windows.h>
#include <winhttp.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <commctrl.h>
#include <richedit.h>
#include <commdlg.h>
#include <shellapi.h>
#include <dwmapi.h>
#include <uxtheme.h>
#include <cstring>
#include "json_local.hpp"
#include <filesystem>
#include <thread>
#include <vector>
#include <map>
#include <set>
#include <functional>
#include <stdexcept>
#include <algorithm>
#include <cwctype>
#include <cwchar>
#include <atomic>
using namespace std; namespace fs=std::filesystem;
atomic<bool> english{false};
const wchar_t* tr(const wchar_t* pl,const wchar_t* en){return english.load()?en:pl;}
const char* tr(const char* pl,const char* en){return english.load()?en:pl;}
__declspec(noinline) string u(const wstring&s){if(s.empty())return {}; int n=WideCharToMultiByte(CP_UTF8,0,s.data(),(int)s.size(),nullptr,0,nullptr,nullptr);string r(n,0);WideCharToMultiByte(CP_UTF8,0,s.data(),(int)s.size(),r.data(),n,nullptr,nullptr);return r;}
__declspec(noinline) wstring w(const string&s){if(s.empty())return {};int n=MultiByteToWideChar(CP_UTF8,0,s.data(),(int)s.size(),nullptr,0);wstring r(n,0);MultiByteToWideChar(CP_UTF8,0,s.data(),(int)s.size(),r.data(),n);return r;}
string enc(const string&s){string r;const char*h="0123456789ABCDEF";for(unsigned char c:s){if((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='-'||c=='_'||c=='.'||c=='~')r+=c;else{r+='%';r+=h[c>>4];r+=h[c&15];}}return r;}
struct DsmError:runtime_error{int code; explicit DsmError(int c):runtime_error("DSM error: "+to_string(c)),code(c){}};
struct Unsupported:runtime_error{using runtime_error::runtime_error;};
atomic<bool> cancelRequested{false};
atomic<bool> shutdownRequested{false};
void wipe(string& s){if(!s.empty())SecureZeroMemory(s.data(),s.size());}
void wipe(wstring& s){if(!s.empty())SecureZeroMemory(s.data(),s.size()*sizeof(wchar_t));}
struct WipeString{string& s;~WipeString(){wipe(s);}};
using Fields=vector<pair<string,string>>;
string form(const Fields& f){string r;for(auto& p:f){if(!r.empty())r+='&';r+=enc(p.first)+"="+enc(p.second);}return r;}
struct DiskHandle { HANDLE h; explicit DiskHandle(HANDLE v):h(v){} ~DiskHandle(){if(h!=INVALID_HANDLE_VALUE)CloseHandle(h);} DiskHandle(const DiskHandle&)=delete; };
string readDisk(const fs::path& p, LONGLONG limit, const char* openError, const char* sizeError){DiskHandle f(CreateFileW(p.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,nullptr));if(f.h==INVALID_HANDLE_VALUE)throw runtime_error(openError);LARGE_INTEGER n{};if(!GetFileSizeEx(f.h,&n)||n.QuadPart<0||n.QuadPart>limit)throw runtime_error(sizeError);string data((size_t)n.QuadPart,0);DWORD got=0;if(!data.empty()&&(!ReadFile(f.h,data.data(),(DWORD)data.size(),&got,nullptr)||got!=data.size()))throw runtime_error("File read failed");return data;}
void writeDisk(const fs::path& p,const string& data,DWORD disposition){DiskHandle f(CreateFileW(p.c_str(),GENERIC_WRITE,0,nullptr,disposition,FILE_ATTRIBUTE_NORMAL,nullptr));DWORD n=0;if(f.h==INVALID_HANDLE_VALUE||data.size()>MAXDWORD||!WriteFile(f.h,data.data(),(DWORD)data.size(),&n,nullptr)||n!=data.size()||!FlushFileBuffers(f.h))throw runtime_error("Storage write failed");}
string readfile(const fs::path&p){return readDisk(p,32LL*1024*1024,tr("Nie można odczytać pliku","Cannot read file"),tr("Plik za duży","File too large"));}
string winhttpError(DWORD e){const char* hint=nullptr;switch(e){case 12005:case 12006:hint=tr("nieprawidłowy adres DSM","invalid DSM address");break;case 12007:hint=tr("nie można znaleźć adresu NAS","cannot resolve the NAS address");break;case 12029:case 12030:hint=tr("nie można połączyć się z NAS (sprawdź adres i port)","cannot connect to the NAS (check address and port)");break;case 12002:hint=tr("przekroczono czas oczekiwania","timed out");break;case 12037:case 12038:case 12045:case 12057:case 12175:hint=tr("błąd certyfikatu SSL — zaznacz „Nie weryfikuj certyfikatu SSL”","SSL certificate error — enable “Do not verify SSL certificate”");break;}return "WinHTTP: "+to_string(e)+(hint?string(" (")+hint+")":string());}
struct H {HINTERNET h; H(HINTERNET x):h(x){if(!h)throw runtime_error(winhttpError(GetLastError()));}~H(){WinHttpCloseHandle(h);}operator HINTERNET(){return h;} H(const H&)=delete;};
void check(BOOL b){if(!b)throw runtime_error(winhttpError(GetLastError()));}
struct Part{string key,value,filename;};
struct NAS{wstring host,base; INTERNET_PORT port; bool tls,insecure; H session; string sid,auth,task,task2,info; string authVersion="6";
fs::path cachePath; wstring cacheAddress; string uriPreference,filePreference;
void loadPreferences(const fs::path& path,const wstring& address){cachePath=path;cacheAddress=address; wchar_t stored[32768]{}; GetPrivateProfileStringW(L"API",L"address",L"",stored,32768,path.c_str()); if(address!=stored)return; wchar_t value[32]{}; GetPrivateProfileStringW(L"API",L"links",L"",value,32,path.c_str());uriPreference=u(value); GetPrivateProfileStringW(L"API",L"files",L"",value,32,path.c_str());filePreference=u(value);}
void rememberPreference(bool file,const string& method){auto& pref=file?filePreference:uriPreference; if(pref==method)return; pref=method; if(cachePath.empty())return; wchar_t stored[32768]{}; GetPrivateProfileStringW(L"API",L"address",L"",stored,32768,cachePath.c_str()); if(cacheAddress!=stored){if(!WritePrivateProfileStringW(L"API",nullptr,nullptr,cachePath.c_str()))return; if(!WritePrivateProfileStringW(L"API",L"address",cacheAddress.c_str(),cachePath.c_str()))return;} WritePrivateProfileStringW(L"API",file?L"files":L"links",w(method).c_str(),cachePath.c_str());}

NAS(wstring url,bool ins,bool monitoring=false):insecure(ins),session(WinHttpOpen(L"SendToNAS/1.0",WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,nullptr,nullptr,0)){{size_t first=url.find_first_not_of(L" \t\r\n"),last=url.find_last_not_of(L" \t\r\n");url=first==wstring::npos?wstring():url.substr(first,last-first+1);}if(url.find(L"://")==wstring::npos)url=(url.size()>=5&&url.substr(url.size()-5)==L":5000"?L"http://":L"https://")+url;URL_COMPONENTS c{};c.dwStructSize=sizeof(c);c.dwHostNameLength=c.dwUrlPathLength=c.dwSchemeLength=(DWORD)-1;check(WinHttpCrackUrl(url.c_str(),0,0,&c));host.assign(c.lpszHostName,c.dwHostNameLength);if(c.dwUrlPathLength)base.assign(c.lpszUrlPath,c.dwUrlPathLength);while(!base.empty()&&base.back()==L'/')base.pop_back();port=c.nPort;tls=c.nScheme==INTERNET_SCHEME_HTTPS;if(!tls&&c.nScheme!=INTERNET_SCHEME_HTTP)throw runtime_error(tr("Nieprawidłowy adres DSM","Invalid DSM address"));int timeout=monitoring?5000:30000; WinHttpSetTimeouts(session,timeout,timeout,timeout,timeout);}
json req(string path,Fields q={},Fields data={},vector<Part> parts={}){if(shutdownRequested.load())throw runtime_error("Shutdown requested");if(path.empty())throw Unsupported(tr("API niedostępne","API unavailable"));string body;WipeString bodyGuard{body};wstring header; if(!parts.empty()){string b="----SendToNAS"+to_string(GetTickCount64());for(auto&p:parts){body+="--"+b+"\r\nContent-Disposition: form-data; name=\""+p.key+"\"";if(!p.filename.empty())body+="; filename=\""+p.filename+"\"\r\nContent-Type: application/x-bittorrent";body+="\r\n\r\n"+p.value+"\r\n";}body+="--"+b+"--\r\n";header=w("Content-Type: multipart/form-data; boundary="+b);}else if(!data.empty()){body=form(data);header=L"Content-Type: application/x-www-form-urlencoded";}wstring target=base+L"/webapi/"+w(path+(q.empty()?"":"?"+form(q)));H conn(WinHttpConnect(session,host.c_str(),port,0));H r(WinHttpOpenRequest(conn,body.empty()?L"GET":L"POST",target.c_str(),nullptr,WINHTTP_NO_REFERER,WINHTTP_DEFAULT_ACCEPT_TYPES,tls?WINHTTP_FLAG_SECURE:0));DWORD redirect=WINHTTP_OPTION_REDIRECT_POLICY_NEVER;check(WinHttpSetOption(r,WINHTTP_OPTION_REDIRECT_POLICY,&redirect,sizeof(redirect)));if(tls&&insecure){DWORD flags=SECURITY_FLAG_IGNORE_UNKNOWN_CA|SECURITY_FLAG_IGNORE_CERT_CN_INVALID|SECURITY_FLAG_IGNORE_CERT_DATE_INVALID|SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE;check(WinHttpSetOption(r,WINHTTP_OPTION_SECURITY_FLAGS,&flags,sizeof(flags)));}check(WinHttpSendRequest(r,header.empty()?WINHTTP_NO_ADDITIONAL_HEADERS:header.c_str(),header.empty()?0:(DWORD)-1,body.empty()?nullptr:body.data(),(DWORD)body.size(),(DWORD)body.size(),0));check(WinHttpReceiveResponse(r,nullptr));DWORD status=0,n=sizeof(status);check(WinHttpQueryHeaders(r,WINHTTP_QUERY_STATUS_CODE|WINHTTP_QUERY_FLAG_NUMBER,nullptr,&status,&n,nullptr));if(status<200||status>=300)throw runtime_error("HTTP "+to_string(status));string out;char buf[8192];DWORD got;do{if(shutdownRequested.load())throw runtime_error("Shutdown requested");check(WinHttpReadData(r,buf,sizeof(buf),&got));if(out.size()+got>8*1024*1024)throw runtime_error("Response too large");out.append(buf,got);}while(got);auto j=json::parse(out);if(!j.value("success",false))throw DsmError(j.value("error",json::object()).value("code",-1));return j.value("data",json::object());}
void login(string user,string pass,string otp){auto j=req("query.cgi",{{"api","SYNO.API.Info"},{"version","1"},{"method","query"},{"query","SYNO.API.Auth,SYNO.DownloadStation.Task,SYNO.DownloadStation2.Task,SYNO.DownloadStation.Info"}});auto p=[&](string k){return j.contains(k)?j[k].value("path",string{}):string{};};auto supports=[&](string k,int v){return j.contains(k)&&j[k].value("minVersion",1)<=v&&j[k].value("maxVersion",0)>=v;}; for(int v=6;v>=3;--v)if(supports("SYNO.API.Auth",v)){authVersion=to_string(v);break;} auth=p("SYNO.API.Auth"); if(!supports("SYNO.API.Auth",stoi(authVersion)))throw Unsupported("Auth API version");task=p("SYNO.DownloadStation.Task");task2=p("SYNO.DownloadStation2.Task");info=p("SYNO.DownloadStation.Info");if(!supports("SYNO.DownloadStation.Task",1))task.clear();if(!supports("SYNO.DownloadStation2.Task",2))task2.clear();if(!supports("SYNO.DownloadStation.Info",1))info.clear();WipeString pwGuard{pass},otpGuard{otp};Fields f={{"api","SYNO.API.Auth"},{"version",authVersion},{"method","login"},{"account",user},{"passwd",pass},{"session","DownloadStation"},{"format","sid"}};if(!otp.empty())f.push_back({"otp_code",otp});try{sid=req(auth,{},f).at("sid").get<string>();}catch(const DsmError& e){const char* m=nullptr;switch(e.code){case 400:m=tr("nieprawidłowy login lub hasło","incorrect username or password");break;case 401:m=tr("konto jest wyłączone","account is disabled");break;case 402:m=tr("brak uprawnień","permission denied");break;case 403:m=tr("wymagany kod 2FA","2FA code required");break;case 404:m=tr("błędny kod 2FA","incorrect 2FA code");break;case 406:m=tr("DSM wymusza 2FA dla tego konta","DSM enforces 2FA for this account");break;case 407:m=tr("adres IP jest zablokowany w DSM","IP address is blocked by DSM");break;case 408:case 409:case 410:m=tr("hasło wygasło lub wymaga zmiany","password expired or must be changed");break;}if(!m)throw;throw runtime_error(string(m)+" ("+e.what()+")");}}
~NAS(){if(!sid.empty())try{req(auth,{{"api","SYNO.API.Auth"},{"version",authVersion},{"method","logout"},{"session","DownloadStation"},{"_sid",sid}});}catch(...) {}}
enum class Method {DS2, Folder, V1, V1Query};
static const char* methodName(Method m){switch(m){case Method::DS2:return "DS2";case Method::Folder:return "DS2+folder";case Method::V1:return "v1";default:return "v1-q";}}
string attempt(const string& payload,bool file=false){Method methods[]={Method::DS2,Method::Folder,Method::V1,Method::V1Query};if(!file)methods[1]=Method::V1;int count=file?4:2;const auto& pref=file?filePreference:uriPreference;for(int i=1;i<count;++i)if(pref==methodName(methods[i])){Method m=methods[i];for(int j=i;j>0;--j)methods[j]=methods[j-1];methods[0]=m;break;}string err;for(int i=0;i<count;++i){string name=methodName(methods[i]);try{if(cancelRequested)throw runtime_error(tr("Anulowano","Cancelled"));sendMethod(methods[i],payload,file);rememberPreference(file,name);return name;}catch(const Unsupported&e){err+=name+": "+e.what()+" | ";}catch(const DsmError&e){err+=name+": "+e.what()+" | ";if(e.code!=101&&e.code!=102&&e.code!=103&&e.code!=104&&e.code!=114&&e.code!=120)throw runtime_error(err);}}throw Unsupported(err);}
void v2(string type,vector<Part> p,string dest=""){vector<Part> f={{"type",json(type).dump(),""},{"create_list","false",""}};if(!dest.empty())f.push_back({"destination",json(dest).dump(),""});f.insert(f.end(),p.begin(),p.end());req(task2,{{"api","SYNO.DownloadStation2.Task"},{"version","2"},{"method","create"},{"_sid",sid}},{},f);}
void sendMethod(Method m,const string& payload,bool file){if(!file){if(m==Method::DS2){v2("url",{{"url",json::array({payload}).dump(),""}});return;}string t;for(char c:payload){if(c==',')t+="%2C";else t+=c;}req(task,{},{{"api","SYNO.DownloadStation.Task"},{"version","1"},{"method","create"},{"_sid",sid},{"uri",t}});return;}if(m==Method::DS2||m==Method::Folder){vector<Part> f={{"file","[\"fileData\"]",""},{"fileData",payload,"task.torrent"}};string d;if(m==Method::Folder){d=req(info.empty()?"DownloadStation/info.cgi":info,{{"api","SYNO.DownloadStation.Info"},{"version","1"},{"method","getconfig"},{"_sid",sid}}).value("default_destination",string{});if(d.empty())throw runtime_error(tr("Brak folderu","Missing destination folder"));}v2("file",f,d);return;}if(m==Method::V1)req(task,{{"_sid",sid}},{},{{"api","SYNO.DownloadStation.Task",""},{"version","1",""},{"method","create",""},{"file",payload,"task.torrent"}});else req(task,{{"api","SYNO.DownloadStation.Task"},{"version","1"},{"method","create"},{"_sid",sid}},{},{{"file",payload,"task.torrent"}});}
string uri(string s){return attempt(s);}
string file(const fs::path&p){return attempt(readfile(p),true);}
};
// Bencode: preserve the exact byte range of the info dictionary.
struct B{const string&s;size_t i=0,lo=0,hi=0;json parse(int depth=0){if(depth>100||i>=s.size())throw runtime_error(tr("Błędny torrent","Invalid torrent"));char c=s[i++];if(c=='d'||c=='l'){json j=c=='d'?json::object():json::array();while(i<s.size()&&s[i]!='e'){if(c=='d'){auto k=parse(depth+1).get<string>();size_t a=i;auto v=parse(depth+1);if(j.contains(k))throw runtime_error("Duplicate bencode key");if(depth==0&&k=="info"){if(!v.is_object())throw runtime_error("Invalid info");lo=a;hi=i;}j[k]=v;}else j.push_back(parse(depth+1));}if(i>=s.size())throw runtime_error(tr("Błędny torrent","Invalid torrent"));++i;return j;}if(c=='i'){auto e=s.find('e',i);if(e==string::npos)throw runtime_error(tr("Błędny torrent","Invalid torrent"));auto token=s.substr(i,e-i);size_t used=0;auto v=stoll(token,&used);if(used!=token.size()||to_string(v)!=token)throw runtime_error("Invalid bencode integer");i=e+1;return v;}if(c<'0'||c>'9')throw runtime_error(tr("Błędny torrent","Invalid torrent"));--i;auto e=s.find(':',i);if(e==string::npos)throw runtime_error(tr("Błędny torrent","Invalid torrent"));auto token=s.substr(i,e-i);size_t used=0;auto n=stoull(token,&used);if(used!=token.size()||to_string(n)!=token)throw runtime_error("Invalid bencode length");i=e+1;if(n>s.size()-i)throw runtime_error(tr("Błędny torrent","Invalid torrent"));auto v=s.substr(i,(size_t)n);i+=(size_t)n;return v;}};
string magnet(const string&s){B b{s};auto j=b.parse();if(b.i!=s.size()||!b.hi)throw runtime_error(tr("Brak info","Missing info dictionary"));unsigned char hash[20];BCRYPT_ALG_HANDLE a=nullptr; if(BCryptOpenAlgorithmProvider(&a,BCRYPT_SHA1_ALGORITHM,nullptr,0)<0)throw runtime_error("SHA1");auto rc=BCryptHash(a,nullptr,0,(PUCHAR)(s.data()+b.lo),(ULONG)(b.hi-b.lo),hash,20);BCryptCloseAlgorithmProvider(a,0);if(rc<0)throw runtime_error("SHA1");string r="magnet:?xt=urn:btih:";const char*h="0123456789abcdef";for(auto c:hash){r+=h[c>>4];r+=h[c&15];}auto name=j.at("info").value("name",string{});if(!name.empty())r+="&dn="+enc(name);set<string> seen;auto add=[&](const json&t){if(t.is_string()){auto v=t.get<string>();if(seen.insert(v).second)r+="&tr="+enc(v);}};if(j.contains("announce"))add(j["announce"]);if(j.contains("announce-list"))for(auto&t:j["announce-list"]){if(t.is_array())for(auto&x:t)add(x);else add(t);}return r;}
HWND win,url,user,pass,otp,remember,insecure,fallback,themeCombo,topmost,language,links,queueList,logbox,sendbtn,progress;HFONT font;HBRUSH brush,fieldBrush; UINT dpi=96; int scalePercent=0; const int scaleValues[]={0,70,75,80,90,100,125,150,175,200}; HWND nasSummary=nullptr, nasSummaryUser=nullptr; wstring headerModel, headerSystem, headerStorage; map<wstring,double> headerFreeRatio;
struct DiskCapacity { optional<uint64_t> free,total; };
map<wstring,DiskCapacity> headerCapacity;
HWND snapCheck=nullptr, capacityCombo=nullptr, capacityDigitsCombo=nullptr;
bool snapEnabled=true;
int capacityUnit=2, capacityDigits=1;
const wchar_t* capacityKeys[]={L"auto_iec",L"auto_si",L"GB",L"GiB",L"TB",L"TiB"};
void capacityLanguage();
void rebuildHeaderStorage(); HWND nasSettings=nullptr; HWND settings=nullptr, scaleCombo=nullptr, linkLabel=nullptr; // Shared header/footer and three mutually exclusive pages.
constexpr int mainWidth=540,mainHeight=490;
constexpr int pageSend=0,pageDownloads=1,pageLog=2;
int activePage=pageSend,controlPage=-1;
HWND pageButtons[3]{};
HWND queueLabel=nullptr;
void updateQueueTitle();
void setPage(int page,bool focus=false);
struct Layout { HWND h; int x,y,w,hgt; int page=-1; }; vector<Layout> layout; struct Caption { HWND h; const wchar_t* pl; const wchar_t* en; }; vector<Caption> captions;
struct Palette { const wchar_t* name; COLORREF bg,field,button,fg,value,accent,bottom; };
const Palette palettes[]={
{L"ASUS ROG",RGB(33,8,7),RGB(16,16,16),RGB(41,24,25),RGB(229,215,212),RGB(229,190,186),RGB(184,39,50),RGB(19,12,12)},
{L"Black",RGB(0,0,0),RGB(16,16,16),RGB(32,32,32),RGB(224,224,224),RGB(185,209,229),RGB(69,100,126),RGB(0,0,0)},
{L"Burnt Orange",RGB(38,23,30),RGB(50,37,44),RGB(68,48,57),RGB(216,184,168),RGB(212,147,131),RGB(147,91,75),RGB(38,23,30)},
{L"Dark Mint Gradient",RGB(23,27,55),RGB(25,45,62),RGB(35,58,77),RGB(218,225,238),RGB(143,205,185),RGB(48,102,105),RGB(12,33,55)},
{L"Dark Mint",RGB(31,32,41),RGB(44,45,53),RGB(53,55,65),RGB(222,222,228),RGB(143,205,185),RGB(48,102,105),RGB(31,32,41)},
{L"Dark",RGB(43,44,52),RGB(54,55,64),RGB(65,67,78),RGB(224,224,232),RGB(155,188,233),RGB(69,106,156),RGB(43,44,52)},
{L"Light",RGB(247,247,247),RGB(255,255,255),RGB(231,231,231),RGB(32,32,32),RGB(32,32,32),RGB(32,95,132),RGB(247,247,247)},
{L"Retro Wave",RGB(31,13,58),RGB(48,32,71),RGB(68,43,88),RGB(228,183,170),RGB(209,140,174),RGB(134,80,128),RGB(31,13,58)}
};
int themeIndex=6;
const Palette& pal(){return palettes[themeIndex];}
COLORREF blend(COLORREF a,COLORREF b,int n,int d){return RGB((GetRValue(a)*(d-n)+GetRValue(b)*n)/d,(GetGValue(a)*(d-n)+GetGValue(b)*n)/d,(GetBValue(a)*(d-n)+GetBValue(b)*n)/d);}
void updateNasSummary();
extern bool busy;
void dmLanguage();
void applyLanguage(){dmLanguage();capacityLanguage();rebuildHeaderStorage();updateNasSummary();if(settings)SetWindowTextW(settings,tr(L"Ustawienia",L"Settings"));if(nasSettings)SetWindowTextW(nasSettings,tr(L"Ustawienia NAS",L"NAS Settings"));SetWindowTextW(win,tr(L"Wyślij do Download Station",L"Send to Download Station"));for(auto& c:captions){SetWindowTextW(c.h,(english.load()?c.en:c.pl));InvalidateRect(c.h,nullptr,TRUE);}if(busy)SetWindowTextW(sendbtn,tr(L"Anuluj",L"Cancel"));updateQueueTitle();}
void applyTopmost(){SetWindowPos(win,SendMessage(topmost,BM_GETCHECK,0,0)==BST_CHECKED?HWND_TOPMOST:HWND_NOTOPMOST,0,0,0,0,SWP_NOMOVE|SWP_NOSIZE|SWP_NOACTIVATE);}
HWND clipEnable=nullptr,clipMode=nullptr,clipSound=nullptr,clipLog=nullptr; bool clipListening=false,clipPrompt=false; DWORD clipSequence=0; vector<wstring> clipPending;
void refreshClip();
thread worker; bool busy=false;vector<fs::path> paths;fs::path config;const UINT LOG=WM_APP+1,DONE=WM_APP+2;struct Result{set<wstring> links;set<fs::path> files;size_t total=0;};
wstring text(HWND h){int n=GetWindowTextLengthW(h);wstring s(n+1,0);GetWindowTextW(h,s.data(),n+1);s.resize(n);return s;}bool tick(HWND h){return SendMessage(h,BM_GETCHECK,0,0)==BST_CHECKED;}void setChecked(HWND h,bool v){SendMessage(h,BM_SETCHECK,v?BST_CHECKED:BST_UNCHECKED,0);}void append(HWND h,wstring s){SendMessage(h,EM_SETSEL,-1,-1);SendMessage(h,EM_REPLACESEL,FALSE,(LPARAM)s.c_str());}struct LogEntry { wstring text; int kind; }; vector<LogEntry> journal;
void renderLogEntry(const LogEntry& e){
    auto insert=[&](const wstring& value,COLORREF color){
        SendMessageW(logbox,EM_SETSEL,-1,-1);
        CHARFORMAT2W cf{};cf.cbSize=sizeof(cf);cf.dwMask=CFM_COLOR;cf.crTextColor=color;
        SendMessageW(logbox,EM_SETCHARFORMAT,SCF_SELECTION,(LPARAM)&cf);
        SendMessageW(logbox,EM_REPLACESEL,FALSE,(LPARAM)value.c_str());
    };
    COLORREF normal=pal().value;
    COLORREF color=e.kind==1?(themeIndex==6?RGB(20,105,45):RGB(120,215,155)):e.kind==2?(themeIndex==6?RGB(170,30,40):RGB(255,135,140)):normal;
    size_t stamp=(std::min)(size_t(11),e.text.size());
    insert(e.text.substr(0,stamp),normal);insert(e.text.substr(stamp),color);insert(L"\r\n",normal);
    SendMessageW(logbox,EM_SETSEL,-1,-1);SendMessageW(logbox,EM_SCROLLCARET,0,0);
}
void refreshLog();
void log(wstring s){SYSTEMTIME t{};GetLocalTime(&t);wchar_t stamp[32];swprintf_s(stamp,L"[%02u:%02u:%02u] ",t.wHour,t.wMinute,t.wSecond);int kind=(s.find(L"[BŁĄD]")!=wstring::npos||s.find(L"[ERROR]")!=wstring::npos||s.rfind(L"Błąd",0)==0)?2:(s.rfind(L"[OK]",0)==0||s==L"Zalogowano."||s==L"Logged in.")?1:0;journal.push_back({wstring(stamp)+s,kind});if(journal.size()>2000){journal.erase(journal.begin(),journal.begin()+100);refreshLog();}else renderLogEntry(journal.back());}
void refreshLog(){bool redraw=(GetWindowLongPtrW(logbox,GWL_STYLE)&WS_VISIBLE)!=0;if(redraw)SendMessage(logbox,WM_SETREDRAW,FALSE,0);SetWindowTextW(logbox,L"");SendMessage(logbox,EM_SETBKGNDCOLOR,0,pal().field);for(const auto& e:journal)renderLogEntry(e);if(redraw)SendMessage(logbox,WM_SETREDRAW,TRUE,0);InvalidateRect(logbox,nullptr,FALSE);SendMessageW(logbox,EM_SETSEL,-1,-1);SendMessageW(logbox,EM_SCROLLCARET,0,0);}
atomic<bool> logApi{false}; HWND logApiCheck=nullptr;
// Keep credentials and arbitrary query/fragment values out of the journal.
string logAddress(string a){
    auto scheme=a.find("://");
    if(scheme!=string::npos){auto begin=scheme+3;auto end=a.find_first_of("/?#",begin);auto at=a.rfind('@',end==string::npos?a.size():end);if(at!=string::npos&&at>=begin)a.replace(begin,at-begin,"***");}
    auto q=a.find('?');auto hash=a.find('#');
    if(hash!=string::npos){a.erase(hash);a+="#***";}
    if(q!=string::npos&&(hash==string::npos||q<hash)){
        auto end=a.find('#',q);string query=a.substr(q+1,end==string::npos?string::npos:end-q-1), safe;
        size_t pos=0;while(pos<query.size()){auto next=query.find('&',pos);auto part=query.substr(pos,next==string::npos?string::npos:next-pos);auto eq=part.find('=');auto key=part.substr(0,eq);if(!safe.empty())safe+='&';
            if(a.rfind("magnet:",0)==0&&key=="xt"&&part.rfind("xt=urn:btih:",0)==0&&part.find_first_not_of("0123456789abcdefABCDEFabcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ234567",12)==string::npos)safe+=part;
            else safe+=(key.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-. ")==string::npos&&eq!=string::npos?key+"=***":"***");
            if(next==string::npos)break;pos=next+1;
        }a.replace(q+1,end==string::npos?string::npos:end-q-1,safe);
    }return a;
}
string logVia(const string& via){return logApi.load()?" ("+via+")":"";}
void post(string s){auto p=new wstring(w(s));if(!PostMessage(win,LOG,0,(LPARAM)p))delete p;}
void updateNasSummary(){
    if(!nasSummary || !nasSummaryUser) return;
    auto address=text(url), account=text(user);
    bool http=address.rfind(L"http://",0)==0 || (address.find(L"://")==wstring::npos && address.size()>=5 && address.substr(address.size()-5)==L":5000");
    auto scheme=address.find(L"://");
    if(scheme!=wstring::npos) address.erase(0,scheme+3);
    auto end=address.find_first_of(L"/?#"); if(end!=wstring::npos) address.resize(end);
    auto at=address.rfind(L'@'); if(at!=wstring::npos) address.erase(0,at+1);
    bool configured=!address.empty() && !account.empty();
    auto title=configured?L"NAS: "+address:wstring(tr(L"NAS: nie skonfigurowano",L"NAS: not configured"));
    auto detail=configured?wstring(tr(L"Użytkownik: ",L"User: "))+account+L"  |  "+(http?L"HTTP":L"HTTPS"):wstring(tr(L"Uzupełnij dane w ustawieniach NAS.",L"Enter connection details in NAS Settings."));
    SetWindowTextW(nasSummary,title.c_str()); SetWindowTextW(nasSummaryUser,detail.c_str());
    InvalidateRect(nasSummary,nullptr,FALSE); InvalidateRect(nasSummaryUser,nullptr,FALSE);
}
// DPAPI uses the current Windows user; retain the existing UTF-8/Base64 format.
struct LocalBlob { DATA_BLOB value{}; ~LocalBlob(){if(value.pbData)LocalFree(value.pbData);} };
string protect(const string& s){
 DATA_BLOB in{(DWORD)s.size(),(BYTE*)s.data()}; LocalBlob out;
 if(!CryptProtectData(&in,L"SendToNAS",nullptr,nullptr,nullptr,CRYPTPROTECT_UI_FORBIDDEN,&out.value))throw runtime_error("DPAPI protect: "+to_string(GetLastError()));
 DWORD n=0; const DWORD flags=CRYPT_STRING_BASE64|CRYPT_STRING_NOCRLF;
 if(!CryptBinaryToStringA(out.value.pbData,out.value.cbData,flags,nullptr,&n)||!n)throw runtime_error("Base64 size: "+to_string(GetLastError()));
 string r(n,0); if(!CryptBinaryToStringA(out.value.pbData,out.value.cbData,flags,r.data(),&n))throw runtime_error("Base64 encode: "+to_string(GetLastError()));
 r.resize(n); while(!r.empty()&&r.back()==0)r.pop_back(); if(r.empty())throw runtime_error("Base64 empty"); return r;
}
string unprotect(const string& s){
 if(s.empty())return {}; DWORD n=0;
 if(!CryptStringToBinaryA(s.c_str(),0,CRYPT_STRING_BASE64,nullptr,&n,nullptr,nullptr)||!n)throw runtime_error("Base64 size: "+to_string(GetLastError()));
 vector<BYTE> b(n); if(!CryptStringToBinaryA(s.c_str(),0,CRYPT_STRING_BASE64,b.data(),&n,nullptr,nullptr))throw runtime_error("Base64 decode: "+to_string(GetLastError()));
 DATA_BLOB in{n,b.data()}; LocalBlob out;
 if(!CryptUnprotectData(&in,nullptr,nullptr,nullptr,nullptr,CRYPTPROTECT_UI_FORBIDDEN,&out.value))throw runtime_error("DPAPI unprotect: "+to_string(GetLastError()));
 string r((char*)out.value.pbData,out.value.cbData); if(out.value.cbData)SecureZeroMemory(out.value.pbData,out.value.cbData); return r;
}
bool passwordDirty=false;bool loadingConfig=false;
HWND trayOpts[6]{};
const wchar_t* trayKeys[]={L"tray_minimize",L"tray_close",L"tray_start_hidden",L"tray_autostart",L"tray_notify_clip",L"tray_notify_done"};
extern bool trayError; void trayUpdate(); void trayAutostart();
void dmSaveColumns(); void dmResetColumns(); void dmLoadColumns();
void save(){updateNasSummary();try{if(!fs::exists(config)){writeDisk(config,"\xff\xfe",CREATE_NEW);}auto put=[&](const wchar_t* k,const wstring& v){if(!WritePrivateProfileStringW(L"Settings",k,v.c_str(),config.c_str()))throw runtime_error("INI: "+to_string(GetLastError()));};for(int i=0;i<6;i++)put(trayKeys[i],tick(trayOpts[i])?L"1":L"0");put(L"log_api",logApi.load()?L"1":L"0");put(L"clipboard_enabled",tick(clipEnable)?L"1":L"0");put(L"clipboard_mode",to_wstring(SendMessage(clipMode,CB_GETCURSEL,0,0)));put(L"clipboard_sound",tick(clipSound)?L"1":L"0");put(L"clipboard_log",tick(clipLog)?L"1":L"0");put(L"layout_version",L"8");put(L"active_page",to_wstring(activePage));put(L"scale",to_wstring(scalePercent));put(L"snap_edges",snapEnabled?L"1":L"0");put(L"nas_capacity_unit",capacityKeys[capacityUnit]);put(L"nas_capacity_digits",to_wstring(capacityDigits));dmSaveColumns(); WINDOWPLACEMENT pos{sizeof(pos)}; if(GetWindowPlacement(win,&pos)){auto r=pos.rcNormalPosition; put(L"window",to_wstring(r.left)+L" "+to_wstring(r.top)+L" "+to_wstring(r.right)+L" "+to_wstring(r.bottom));} put(L"language",english.load()?L"en":L"pl");put(L"topmost",tick(topmost)?L"1":L"0");put(L"url",text(url));put(L"user",text(user));put(L"insecure",tick(insecure)?L"1":L"0");put(L"magnet_fallback",tick(fallback)?L"1":L"0");put(L"theme",pal().name);bool keep=tick(remember);put(L"remember_password",keep?L"1":L"0");
 if(!keep)put(L"password_enc",L"");else if(passwordDirty&&text(pass).empty()){put(L"password_enc",L"");passwordDirty=false;}
 else if(passwordDirty&&!text(pass).empty()){
   try{auto plain=u(text(pass));WipeString guard{plain};put(L"password_enc",w(protect(plain)));passwordDirty=false;}catch(const exception& e){log(w(e.what()));}
 }
 WritePrivateProfileStringW(nullptr,nullptr,nullptr,config.c_str());}catch(const exception& e){log(wstring(tr(L"Błąd zapisu konfiguracji: ",L"Configuration write error: "))+w(e.what()));}}
void load(){loadingConfig=true;try{auto page=GetPrivateProfileIntW(L"Settings",L"active_page",0,config.c_str());activePage=page<=2?int(page):pageSend;auto get=[&](const wchar_t* k){wstring v(32768,0);auto n=GetPrivateProfileStringW(L"Settings",k,L"",v.data(),(DWORD)v.size(),config.c_str());v.resize(n);return v;};for(int i=0;i<6;i++)setChecked(trayOpts[i],GetPrivateProfileIntW(L"Settings",trayKeys[i],i==3?0:1,config.c_str())!=0);logApi=GetPrivateProfileIntW(L"Settings",L"log_api",0,config.c_str())!=0;setChecked(logApiCheck,logApi.load());snapEnabled=GetPrivateProfileIntW(L"Settings",L"snap_edges",1,config.c_str())!=0;setChecked(snapCheck,snapEnabled);
auto unit=get(L"nas_capacity_unit");capacityUnit=2;for(int i=0;i<6;++i)if(unit==capacityKeys[i])capacityUnit=i;
auto digits=GetPrivateProfileIntW(L"Settings",L"nas_capacity_digits",1,config.c_str());capacityDigits=digits<=2?(int)digits:1;
SendMessage(capacityCombo,CB_SETCURSEL,capacityUnit,0);SendMessage(capacityDigitsCombo,CB_SETCURSEL,capacityDigits,0);setChecked(clipEnable,GetPrivateProfileIntW(L"Settings",L"clipboard_enabled",1,config.c_str())!=0);setChecked(clipSound,GetPrivateProfileIntW(L"Settings",L"clipboard_sound",0,config.c_str())!=0);setChecked(clipLog,GetPrivateProfileIntW(L"Settings",L"clipboard_log",1,config.c_str())!=0);scalePercent=GetPrivateProfileIntW(L"Settings",L"scale",0,config.c_str()); if(scalePercent==60)scalePercent=70; int scaleIndex=0; for(int i=0;i<(int)(sizeof(scaleValues)/sizeof(scaleValues[0]));++i)if(scaleValues[i]==scalePercent)scaleIndex=i; scalePercent=scaleValues[scaleIndex]; SendMessage(scaleCombo,CB_SETCURSEL,scaleIndex,0); english.store(get(L"language")==L"en");SendMessage(language,CB_SETCURSEL,english.load()?1:0,0);setChecked(topmost,get(L"topmost")==L"1");SetWindowTextW(url,get(L"url").c_str());SetWindowTextW(user,get(L"user").c_str());auto encrypted=get(L"password_enc");auto rememberSetting=get(L"remember_password");bool keep=rememberSetting.empty()?!encrypted.empty():rememberSetting==L"1";setChecked(remember,keep);
 if(keep&&!encrypted.empty()){try{auto p=unprotect(u(encrypted));WipeString guard{p};auto pw=w(p);SetWindowTextW(pass,pw.c_str());wipe(pw);}catch(const exception& e){log(wstring(tr(L"Błąd odczytu hasła: ",L"Password read error: "))+w(e.what()));}}setChecked(insecure,get(L"insecure")==L"1");setChecked(fallback,get(L"magnet_fallback")==L"1");auto name=get(L"theme");themeIndex=name==L"Ciemny"?3:6;for(int i=0;i<8;i++)if(name==palettes[i].name)themeIndex=i;SendMessage(themeCombo,CB_SETCURSEL,themeIndex,0);}catch(const exception& e){log(w(e.what()));}loadingConfig=false;passwordDirty=false;}
vector<wstring> linkitems;

const UINT TRAYMSG=WM_APP+20, TRAYRESTORE=WM_APP+21;
UINT taskbarCreated=0; bool trayReady=false, trayExit=false, trayError=false;
HICON trayIcon=nullptr; int trayState=-1; wstring trayTip;
void trayAutostart(){
 HKEY key{}; LONG rc=RegCreateKeyExW(HKEY_CURRENT_USER,L"Software\\Microsoft\\Windows\\CurrentVersion\\Run",0,nullptr,0,KEY_SET_VALUE,nullptr,&key,nullptr);
 if(rc==ERROR_SUCCESS){if(tick(trayOpts[3])){wchar_t exe[32768]{}; DWORD n=GetModuleFileNameW(nullptr,exe,32768); if(!n||n>=32768)rc=ERROR_INVALID_PARAMETER;else{wstring cmd=L"\""+wstring(exe)+L"\" --tray-start";rc=RegSetValueExW(key,L"SendToNAS",0,REG_SZ,reinterpret_cast<const BYTE*>(cmd.c_str()),DWORD((cmd.size()+1)*sizeof(wchar_t)));}}else{rc=RegDeleteValueW(key,L"SendToNAS");if(rc==ERROR_FILE_NOT_FOUND)rc=ERROR_SUCCESS;}RegCloseKey(key);}
 if(rc!=ERROR_SUCCESS){log(wstring(tr(L"Błąd autostartu: ",L"Autostart error: "))+to_wstring(rc));}
}
HICON makeTrayIcon(int state){
 int n=GetSystemMetrics(SM_CXSMICON); if(n<16)n=16;
 BITMAPV5HEADER bi{};bi.bV5Size=sizeof(bi);bi.bV5Width=n;bi.bV5Height=-n;bi.bV5Planes=1;bi.bV5BitCount=32;bi.bV5Compression=BI_BITFIELDS;bi.bV5RedMask=0xff0000;bi.bV5GreenMask=0xff00;bi.bV5BlueMask=0xff;bi.bV5AlphaMask=0xff000000;
 void* bits=nullptr;HBITMAP color=CreateDIBSection(nullptr,reinterpret_cast<BITMAPINFO*>(&bi),DIB_RGB_COLORS,&bits,nullptr,0);HBITMAP mask=CreateBitmap(n,n,1,1,nullptr);HDC dc=CreateCompatibleDC(nullptr);
 if(!color||!mask||!dc){if(color)DeleteObject(color);if(mask)DeleteObject(mask);if(dc)DeleteDC(dc);return nullptr;}
 memset(bits,0,n*n*4);auto old=SelectObject(dc,color);HICON base=static_cast<HICON>(LoadImageW(GetModuleHandleW(nullptr),MAKEINTRESOURCEW(101),IMAGE_ICON,n,n,LR_DEFAULTCOLOR));if(base){DrawIconEx(dc,0,0,base,n,n,0,nullptr,DI_NORMAL);DestroyIcon(base);}GdiFlush();SelectObject(dc,old);old=SelectObject(dc,mask);PatBlt(dc,0,0,n,n,BLACKNESS);SelectObject(dc,old);DeleteDC(dc);
 DWORD colors[]={0xff909090,0xff40ad72,0xff438bdb,0xffe6a23c,0xffd94b4b};auto pixels=static_cast<DWORD*>(bits);int radius=(std::max)(3,n/4), center=n-radius-1;for(int y=0;y<n;y++)for(int x=0;x<n;x++){int dx=x-center,dy=y-center;if(dx*dx+dy*dy<=radius*radius)pixels[y*n+x]=colors[state];}ICONINFO ii{};ii.fIcon=TRUE;ii.hbmColor=color;ii.hbmMask=mask;auto result=CreateIconIndirect(&ii);DeleteObject(color);DeleteObject(mask);return result;
}
void trayUpdate(){if(!win||!queueList)return;int state=busy?3:trayError?4:(!linkitems.empty()||!paths.empty())?2:clipListening?1:0;wstring tip=L"SendToNAS | "+wstring(tr(L"Linki: ",L"Links: "))+to_wstring(linkitems.size())+L" | "+tr(L"Pliki: ",L"Files: ")+to_wstring(paths.size());if(trayReady&&state==trayState&&tip==trayTip)return;HICON next=state==trayState&&trayIcon?trayIcon:makeTrayIcon(state);if(!next)return;NOTIFYICONDATAW ni{};ni.cbSize=sizeof(ni);ni.hWnd=win;ni.uID=1;ni.uFlags=NIF_MESSAGE|NIF_ICON|NIF_TIP;ni.uCallbackMessage=TRAYMSG;ni.hIcon=next;wcsncpy_s(ni.szTip,tip.c_str(),_TRUNCATE);if(Shell_NotifyIconW(trayReady?NIM_MODIFY:NIM_ADD,&ni)){trayReady=true;if(trayIcon&&trayIcon!=next)DestroyIcon(trayIcon);trayIcon=next;trayState=state;trayTip=tip;}else{if(next!=trayIcon)DestroyIcon(next);trayReady=false;}}
void trayNotify(const wchar_t* title,const wstring& message){if(!trayReady)return;NOTIFYICONDATAW ni{};ni.cbSize=sizeof(ni);ni.hWnd=win;ni.uID=1;ni.uFlags=NIF_INFO;ni.dwInfoFlags=NIIF_INFO|NIIF_NOSOUND;wcsncpy_s(ni.szInfoTitle,title,_TRUNCATE);wcsncpy_s(ni.szInfo,message.c_str(),_TRUNCATE);Shell_NotifyIconW(NIM_MODIFY,&ni);}
void trayShow(){ShowWindow(win,SW_RESTORE);SetForegroundWindow(win);}
void trayHide(){trayUpdate();if(!trayReady){ShowWindow(win,SW_MINIMIZE);return;}ShowWindow(settings,SW_HIDE);ShowWindow(nasSettings,SW_HIDE);ShowWindow(win,SW_HIDE);}
void trayRemove(){NOTIFYICONDATAW ni{};ni.cbSize=sizeof(ni);ni.hWnd=win;ni.uID=1;Shell_NotifyIconW(NIM_DELETE,&ni);if(trayIcon)DestroyIcon(trayIcon);trayIcon=nullptr;trayReady=false;}
// The queue mirrors the existing vectors: all URL rows first, then torrent rows.
bool insertQueueRow(int row,const wstring& value,bool torrent){
    wstring label=wstring(torrent?L"[.torrent] ":L"[URL] ")+value;
    LVITEMW item{};item.mask=LVIF_TEXT;item.iItem=row;item.pszText=label.data();
    int i=ListView_InsertItem(queueList,&item);
    if(i<0)return false;ListView_SetCheckState(queueList,i,FALSE);updateQueueTitle();return true;
}
wstring queueValue(int row){
    if(row<0)return {};
    size_t i=static_cast<size_t>(row);
    if(i<linkitems.size())return linkitems[i];
    i-=linkitems.size();return i<paths.size()?paths[i].wstring():wstring{};
}
bool eraseQueueRow(int row){
    if(row<0||static_cast<size_t>(row)>=linkitems.size()+paths.size())return false;
    if(!ListView_DeleteItem(queueList,row))return false;
    size_t i=static_cast<size_t>(row);
    if(i<linkitems.size())linkitems.erase(linkitems.begin()+i);
    else paths.erase(paths.begin()+(i-linkitems.size()));
    updateQueueTitle();return true;
}
void updateQueueTitle(){
    if(!queueList)return;
    auto n=to_wstring(ListView_GetItemCount(queueList));
    auto caption=wstring(tr(L"Kolejka linków i plików",L"Link and file queue"))+L" ("+n+L")";
    if(queueLabel&&text(queueLabel)!=caption)SetWindowTextW(queueLabel,caption.c_str());
    caption=wstring(tr(L"Wysyłanie",L"Sending"))+L" ("+n+L")";
    if(pageButtons[0]&&text(pageButtons[0])!=caption)SetWindowTextW(pageButtons[0],caption.c_str());
}
void setPage(int page,bool focus){
    if(page<pageSend||page>pageLog)return;
    activePage=page;
    // Hide the old page first, before showing controls in the new page.
    for(const auto& v:layout)if(v.page>=0&&v.page!=page&&(GetWindowLongPtrW(v.h,GWL_STYLE)&WS_VISIBLE))ShowWindow(v.h,SW_HIDE);
    for(const auto& v:layout)if(v.page==page&&!(GetWindowLongPtrW(v.h,GWL_STYLE)&WS_VISIBLE))ShowWindow(v.h,SW_SHOWNA);
    for(HWND tab:pageButtons)if(tab)InvalidateRect(tab,nullptr,FALSE);
    if(focus&&pageButtons[page])SetFocus(pageButtons[page]);
}

void drawIcon(HDC dc,int id,int x,int y,int size,COLORREF color);
void setupList(HWND list){ListView_SetExtendedListViewStyle(list,LVS_EX_CHECKBOXES|LVS_EX_FULLROWSELECT|LVS_EX_DOUBLEBUFFER|LVS_EX_INFOTIP);LVCOLUMNW col{};col.mask=LVCF_WIDTH;col.cx=500;ListView_InsertColumn(list,0,&col);}
void persistQueue();
void addfile(fs::path p){error_code e;p=fs::absolute(p,e);if(e||!fs::is_regular_file(p,e)||_wcsicmp(p.extension().c_str(),L".torrent")!=0||any_of(paths.begin(),paths.end(),[&](const fs::path& x){return _wcsicmp(x.c_str(),p.c_str())==0;}))return;if(insertQueueRow(static_cast<int>(linkitems.size()+paths.size()),p.wstring(),true)){paths.push_back(p);persistQueue();}}
vector<wstring> getlinks(){return linkitems;}
bool islink(wstring s){if(s.size()>16384||s.find_first_of(L" \t\r\n<>\"")!=wstring::npos)return false;transform(s.begin(),s.end(),s.begin(),::towlower);if(s.rfind(L"magnet:?",0)==0)return s.find(L"xt=urn:btih:")!=wstring::npos||s.find(L"xt=urn:btmh:")!=wstring::npos;for(auto p:{L"http://",L"https://",L"ftp://",L"ftps://",L"sftp://"})if(s.rfind(p,0)==0){auto start=wcslen(p);auto end=s.find_first_of(L"/?#",start);auto host=s.substr(start,end-start);return !host.empty()&&host.find_first_not_of(L".:@")!=wstring::npos;}return false;}
vector<wstring> parseLinks(const wstring& content){vector<wstring> out;size_t pos=0;while(out.size()<500){auto first=content.find_first_not_of(L" \t\r\n\v\f",pos);if(first==wstring::npos)break;auto last=content.find_first_of(L" \t\r\n\v\f",first);auto v=content.substr(first,last==wstring::npos?last:last-first);pos=last;if(islink(v)&&find(out.begin(),out.end(),v)==out.end())out.push_back(v);}return out;}
void addlink(wstring s){auto a=s.find_first_not_of(L" \t\r"),b=s.find_last_not_of(L" \t\r");if(a==wstring::npos)return;s=s.substr(a,b-a+1);if(islink(s)&&find(linkitems.begin(),linkitems.end(),s)==linkitems.end()){if(insertQueueRow(static_cast<int>(linkitems.size()),s,false)){linkitems.push_back(s);persistQueue();}}}
void importLinks(){auto input=text(links);wstring remaining;size_t pos=0;while(pos<input.size()){auto end=input.find(L'\n',pos);auto line=input.substr(pos,end==wstring::npos?end:end-pos);pos=end==wstring::npos?input.size():end+1;auto a=line.find_first_not_of(L" \t\r");if(a==wstring::npos)continue;auto parsed=parseLinks(line);if(!parsed.empty()){for(auto& v:parsed)addlink(v);}else remaining+=line+L"\r\n";}SetWindowTextW(links,remaining.c_str());}
void removeChecked(){if(busy)return;importLinks();for(int i=ListView_GetItemCount(queueList)-1;i>=0;--i)if(ListView_GetCheckState(queueList,i))eraseQueueRow(i);persistQueue();}
void pick(){vector<wchar_t>b(65536);OPENFILENAMEW o{};o.lStructSize=sizeof(o);o.hwndOwner=win;o.lpstrFilter=tr(L"Pliki torrent\0*.torrent\0Wszystkie pliki\0*.*\0",L"Torrent files\0*.torrent\0All files\0*.*\0");o.lpstrTitle=tr(L"Wybierz pliki torrent",L"Select torrent files");o.lpstrFile=b.data();o.nMaxFile=(DWORD)b.size();o.Flags=OFN_EXPLORER|OFN_ALLOWMULTISELECT|OFN_FILEMUSTEXIST|OFN_NOCHANGEDIR;if(GetOpenFileNameW(&o)){fs::path dir=b.data();auto p=b.data()+wcslen(b.data())+1;if(!*p)addfile(dir);else while(*p){addfile(dir/p);p+=wcslen(p)+1;}}}
void notice(HWND owner,const wchar_t* message,const wchar_t* title,bool warning=true);

bool restoringQueue=false, queueBlocked=false;
fs::path sidecar(const wchar_t* name){return config.parent_path()/name;}
void writeProtected(const fs::path& path,const string& data){
 auto tmp=path;tmp+=L".tmp";auto encrypted=protect(data);
 writeDisk(tmp,encrypted,CREATE_ALWAYS);
 if(!MoveFileExW(tmp.c_str(),path.c_str(),MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH))throw runtime_error("Storage replace: "+to_string(GetLastError()));
}
string readProtected(const fs::path& path){if(!fs::exists(path))return {};return unprotect(readDisk(path,64LL*1024*1024,"Storage read failed","Storage too large"));}
void persistQueue(){if(restoringQueue||queueBlocked)return;try{json j=json::object(),l=json::array(),f=json::array();for(auto& x:linkitems)l.push_back(u(x));for(auto& x:paths)f.push_back(u(x.wstring()));j["links"]=l;j["files"]=f;writeProtected(sidecar(L"SendToNAS.queue"),j.dump());}catch(const exception& e){log(wstring(tr(L"Błąd zapisu kolejki: ",L"Queue write error: "))+w(e.what()));}}
void restoreQueue(){restoringQueue=true;try{auto raw=readProtected(sidecar(L"SendToNAS.queue"));if(!raw.empty()){auto j=json::parse(raw);for(auto& x:j.at("links"))addlink(w(x.get<string>()));for(auto& x:j.at("files")){fs::path p=w(x.get<string>());if(insertQueueRow(static_cast<int>(linkitems.size()+paths.size()),p.wstring(),true))paths.push_back(p);else throw runtime_error("Queue row");}}}catch(const exception& e){queueBlocked=true;log(wstring(tr(L"Błąd odczytu kolejki: ",L"Queue read error: "))+w(e.what()));}restoringQueue=false;}
vector<wstring> history;bool historyBlocked=false;
void loadHistory(){try{auto raw=readProtected(sidecar(L"SendToNAS.history"));if(!raw.empty())for(auto& x:json::parse(raw))history.push_back(w(x.get<string>()));}catch(const exception& e){historyBlocked=true;log(w(e.what()));}}
bool historyDirty=false;
void flushHistory(){if(!historyDirty||historyBlocked)return;historyDirty=false;try{json j=json::array();for(auto& x:history)j.push_back(u(x));writeProtected(sidecar(L"SendToNAS.history"),j.dump());}catch(const exception& e){log(w(e.what()));}}
void recordHistory(const wstring& line){if(historyBlocked)return;history.push_back(line);if(history.size()>2000)history.erase(history.begin(),history.begin()+100);historyDirty=true;}
HWND monitorText=nullptr;bool monitorBusy=false,monitorSuspended=false;thread monitorWorker;const UINT MONITOR_DONE=WM_APP+90;
struct DMTask{string id,status;wstring title,destination;double size=0,done=0,down=0,up=0;};
struct DMResult{vector<DMTask> tasks;wstring error,info;map<wstring,DiskCapacity> capacities;};
vector<DMTask> dmTasks; HWND dmFilter=nullptr,dmInterval=nullptr,dmInfo=nullptr; int dmSort=0;bool dmAscending=true;wstring dmSignature; int px(int n);
double dmNumber(const json& j,const string& k){try{auto v=j.value(k,json());return (std::max)(0.0,stod(v.is_string()?v.get<string>():v.dump()));}catch(...){return 0;}}
wstring dmStatus(const string& s){if(s=="downloading")return tr(L"Pobieranie",L"Downloading");if(s=="finished")return tr(L"Ukończono",L"Finished");if(s=="paused")return tr(L"Wstrzymano",L"Paused");if(s=="seeding")return tr(L"Udostępnianie",L"Seeding");if(s=="waiting")return tr(L"Oczekiwanie",L"Waiting");if(s=="error")return tr(L"Błąd",L"Error");if(s=="hash_checking")return tr(L"Sprawdzanie",L"Checking");if(s=="finishing")return tr(L"Kończenie",L"Finishing");if(s=="extracting")return tr(L"Rozpakowywanie",L"Extracting");return w(s);}
double dmPercent(const DMTask& t){return t.status=="finished"||t.status=="seeding"?100:t.size>0?(std::min)(100.0,100*t.done/t.size):0;}
// Keep original byte counts; format only on the GUI thread.
optional<uint64_t> capacityNumber(const json& v,const string& key){
    try{
        const auto& n=v.at(key);
        auto raw=n.is_string()?n.get<string>():n.dump();
        if(raw.empty()||raw.find_first_not_of("0123456789")!=string::npos)return nullopt;
        return stoull(raw);
    }catch(...){return nullopt;}
}
wstring capacityText(optional<uint64_t> bytes,int mode,int digits){
    if(!bytes)return L"—";
    const wchar_t* iec[]={L"B",L"KiB",L"MiB",L"GiB",L"TiB",L"PiB",L"EiB"};
    const wchar_t* si[]={L"B",L"kB",L"MB",L"GB",L"TB",L"PB",L"EB"};
    bool binary=mode==0||mode==3||mode==5;
    double base=binary?1024.0:1000.0;
    double value=static_cast<double>(*bytes);
    int index=0;
    if(mode<2){while(value>=base&&index<6){value/=base;++index;}}
    else{int target=mode<4?3:4;while(index<target){value/=base;++index;}}
    wchar_t buf[80]{};
    swprintf_s(buf,L"%.*f %ls",index==0?0:digits,value,(binary?iec:si)[index]);
    return buf;
}
void rebuildHeaderStorage(){
    headerStorage.clear();
    headerFreeRatio.clear();
    if(headerSystem.empty())return;
    for(const auto& item:headerCapacity){
        const auto& c=item.second;
        if(!headerStorage.empty())headerStorage+=L"\n";
        headerStorage+=item.first+L": "+capacityText(c.free,capacityUnit,capacityDigits)+L" / "+capacityText(c.total,capacityUnit,capacityDigits);
        if(c.free&&c.total&&*c.total>0&&*c.free<=*c.total)
            headerFreeRatio[item.first]=static_cast<double>(*c.free)/static_cast<double>(*c.total);
    }
    if(headerStorage.empty())headerStorage=tr(L"Wolne miejsce: —",L"Free space: —");
    if(dmInfo)InvalidateRect(dmInfo,nullptr,FALSE);
}
void capacityLanguage(){
    if(!capacityCombo)return;
    SendMessage(capacityCombo,CB_RESETCONTENT,0,0);
    for(auto label:{tr(L"Automatycznie (IEC)",L"Automatic (IEC)"),tr(L"Automatycznie (SI)",L"Automatic (SI)"),L"GB",L"GiB",L"TB",L"TiB"})
        SendMessageW(capacityCombo,CB_ADDSTRING,0,(LPARAM)label);
    SendMessage(capacityCombo,CB_SETCURSEL,capacityUnit,0);
}
wstring dmBytes(double n){const wchar_t* units[]={L"B",L"KiB",L"MiB",L"GiB",L"TiB"};int i=0;while(n>=1024&&i<4){n/=1024;++i;}wchar_t buf[80];swprintf_s(buf,L"%.1f %ls",n,units[i]);return buf;}
double dmEta(const DMTask& t){return t.down>0?(std::max)(0.0,t.size-t.done)/t.down:1e30;}
wstring dmCell(const DMTask& t,int c){switch(c){case 0:return t.title;case 1:return dmStatus(t.status);case 2:return to_wstring((int)dmPercent(t))+L"%";case 3:return dmBytes(t.size);case 4:return dmBytes(t.done);case 5:return dmBytes(t.down)+L"/s";case 6:return dmBytes(t.up)+L"/s";case 7:return dmEta(t)<1e12?to_wstring((long long)dmEta(t)/60)+L" min":L"—";}return L"";}
set<string> dmChecked;
void dmCaptureChecks(){if(!monitorText)return;for(int i=0;i<ListView_GetItemCount(monitorText);++i){LVITEMW item{};item.mask=LVIF_PARAM;item.iItem=i;if(ListView_GetItem(monitorText,&item)&&item.lParam>=0&&size_t(item.lParam)<dmTasks.size()){auto& id=dmTasks[item.lParam].id;if(ListView_GetCheckState(monitorText,i))dmChecked.insert(id);else dmChecked.erase(id);}}}
bool dmRendering=false;
set<string> dmSelectedIds(){set<string> s;if(!monitorText)return s;for(int i=ListView_GetNextItem(monitorText,-1,LVNI_SELECTED);i>=0;i=ListView_GetNextItem(monitorText,i,LVNI_SELECTED)){LVITEMW item{};item.mask=LVIF_PARAM;item.iItem=i;if(ListView_GetItem(monitorText,&item)&&item.lParam>=0&&size_t(item.lParam)<dmTasks.size())s.insert(dmTasks[item.lParam].id);}return s;}
void dmRender(const set<string>* keep=nullptr){if(!keep)dmCaptureChecks();if(!monitorText)return;set<string> selected=keep?*keep:dmSelectedIds();int topRow=ListView_GetTopIndex(monitorText); // selection restored by ID after sorting
int filter=(int)SendMessage(dmFilter,CB_GETCURSEL,0,0);vector<int> rows;for(int i=0;i<(int)dmTasks.size();++i){auto& t=dmTasks[i];if(filter<=0||(filter==1&&(t.status=="downloading"||t.status=="seeding"))||(filter==2&&t.status=="finished")||(filter==3&&t.status=="paused")||(filter==4&&t.status=="error"))rows.push_back(i);}
auto number=[](const DMTask& t,int c){switch(c){case 2:return dmPercent(t);case 3:return t.size;case 4:return t.done;case 5:return t.down;case 6:return t.up;default:return dmEta(t);}};stable_sort(rows.begin(),rows.end(),[&](int a,int b){auto& x=dmTasks[a];auto& y=dmTasks[b];return dmSort<2?(dmAscending?dmCell(x,dmSort)<dmCell(y,dmSort):dmCell(y,dmSort)<dmCell(x,dmSort)):(dmAscending?number(x,dmSort)<number(y,dmSort):number(y,dmSort)<number(x,dmSort));});
dmRendering=true;bool redraw=(GetWindowLongPtrW(monitorText,GWL_STYLE)&WS_VISIBLE)!=0;if(redraw)SendMessage(monitorText,WM_SETREDRAW,FALSE,0);ListView_DeleteAllItems(monitorText);for(int k:rows){auto& t=dmTasks[k];auto title=t.title;LVITEMW item{};item.mask=LVIF_TEXT|LVIF_PARAM|LVIF_STATE;item.stateMask=LVIS_STATEIMAGEMASK;item.state=INDEXTOSTATEIMAGEMASK(dmChecked.count(t.id)?2:1);item.iItem=ListView_GetItemCount(monitorText);item.pszText=title.data();item.lParam=k;int row=ListView_InsertItem(monitorText,&item);if(row<0)continue;ListView_SetCheckState(monitorText,row,dmChecked.count(t.id)!=0);for(int c=1;c<8;++c){auto v=dmCell(t,c);ListView_SetItemText(monitorText,row,c,v.data());}if(selected.count(t.id)){ListView_SetItemState(monitorText,row,LVIS_SELECTED,LVIS_SELECTED);}}if(topRow>0&&ListView_GetItemCount(monitorText)>0){RECT ir{};if(ListView_GetItemRect(monitorText,0,&ir,LVIR_BOUNDS)&&ir.bottom>ir.top)ListView_Scroll(monitorText,0,topRow*(ir.bottom-ir.top));}if(redraw)SendMessage(monitorText,WM_SETREDRAW,TRUE,0);dmRendering=false;InvalidateRect(monitorText,nullptr,FALSE);}
void dmLanguage(){if(!dmFilter)return;int sel=(int)SendMessage(dmFilter,CB_GETCURSEL,0,0);SendMessage(dmFilter,CB_RESETCONTENT,0,0);for(auto v:{tr(L"Wszystkie",L"All"),tr(L"Aktywne",L"Active"),tr(L"Ukończone",L"Finished"),tr(L"Wstrzymane",L"Paused"),tr(L"Błędy",L"Errors")})SendMessageW(dmFilter,CB_ADDSTRING,0,(LPARAM)v);SendMessage(dmFilter,CB_SETCURSEL,sel<0?0:sel,0);const wchar_t* names[]={tr(L"Nazwa",L"Name"),tr(L"Status",L"Status"),tr(L"Postęp",L"Progress"),tr(L"Rozmiar",L"Size"),tr(L"Pobrano",L"Downloaded"),tr(L"↓ Pobieranie",L"↓ Download"),tr(L"↑ Wysyłanie",L"↑ Upload"),L"ETA"};for(int i=0;i<8;i++){LVCOLUMNW col{};col.mask=LVCF_TEXT;col.pszText=const_cast<wchar_t*>(names[i]);ListView_SetColumn(monitorText,i,&col);}dmRender();}
void refreshMonitor(string action={},vector<string> ids={},bool manual=false){if(trayExit||monitorBusy||!monitorText||!IsWindowVisible(win)||IsIconic(win))return;bool background=action.empty()&&!manual;if(background&&(monitorSuspended||IsWindowVisible(nasSettings)))return;auto a=text(url),b=text(user),c=text(pass),d=text(otp);if(background&&!d.empty()){wipe(c);wipe(d);return;}if(!background)monitorSuspended=false;bool ins=tick(insecure);if(a.empty()||b.empty()||c.empty()){headerSystem.clear();headerStorage.clear();headerCapacity.clear();headerFreeRatio.clear();SetWindowTextW(dmInfo,tr(L"Uzupełnij ustawienia NAS.",L"Configure NAS first."));InvalidateRect(dmInfo,nullptr,FALSE);return;}monitorBusy=true;try{monitorWorker=thread([a,b,c,d,ins,action,ids]() mutable {auto result=new DMResult;try{NAS nas(a,ins,true);nas.login(u(b),u(c),u(d));if(!action.empty()){string joined;for(auto& id:ids){if(!joined.empty())joined+=",";joined+=id;}auto response=nas.req(nas.task,{},{{"api","SYNO.DownloadStation.Task"},{"version","1"},{"method",action},{"id",joined},{"force_complete","false"},{"_sid",nas.sid}});if(response.is_array())for(auto& item:response)if(item.value("error",0)!=0)throw runtime_error("Task operation failed");}
for(int offset=0;offset<10000;offset+=100){auto j=nas.req(nas.task,{{"api","SYNO.DownloadStation.Task"},{"version","1"},{"method","list"},{"additional","transfer,detail"},{"offset",to_string(offset)},{"limit","100"},{"_sid",nas.sid}});int count=0;for(auto& t:j.at("tasks")){++count;DMTask x;x.id=t.value("id",string{});x.title=w(t.value("title",string{}));x.status=t.value("status",string{});x.size=dmNumber(t,"size");auto add=t.value("additional",json::object());auto transfer=add.value("transfer",json::object());x.done=dmNumber(transfer,"size_downloaded");x.down=dmNumber(transfer,"speed_download");x.up=dmNumber(transfer,"speed_upload");x.destination=w(add.value("detail",json::object()).value("destination",string{}));if(!x.id.empty())result->tasks.push_back(move(x));}if(count<100)break;}
result->info=L"DSM: — | Download Station: —";try{auto j=nas.req(nas.info,{{"api","SYNO.DownloadStation.Info"},{"version","1"},{"method","getinfo"},{"_sid",nas.sid}});result->info=L"DSM: — | Download Station: "+w(j.value("version_string",string("—")));}catch(...){}try{auto q=nas.req("query.cgi",{{"api","SYNO.API.Info"},{"version","1"},{"method","query"},{"query","SYNO.DSM.Info,SYNO.FileStation.List"}});if(q.contains("SYNO.DSM.Info")){auto j=nas.req(q.at("SYNO.DSM.Info").value("path",string{}),{{"api","SYNO.DSM.Info"},{"version","1"},{"method","getinfo"},{"_sid",nas.sid}});auto ver=w(j.value("version_string",string("—")));result->info.replace(5,1,ver);}}catch(...){}try{auto q=nas.req("query.cgi",{{"api","SYNO.API.Info"},{"version","1"},{"method","query"},{"query","SYNO.FileStation.List"}});if(q.contains("SYNO.FileStation.List")){auto j=nas.req(q.at("SYNO.FileStation.List").value("path",string{}),{{"api","SYNO.FileStation.List"},{"version","1"},{"method","list_share"},{"additional","volume_status"},{"_sid",nas.sid}});for(auto& share:j.at("shares")){auto path=w(share.value("path",string{}));auto v=share.value("additional",json::object()).value("volume_status",json::object());if(path.rfind(L"/DISKSTATION_",0)==0&&path.find(L'/',1)==wstring::npos){result->capacities[path.substr(1)]={capacityNumber(v,"freespace"),capacityNumber(v,"totalspace")};}}}}catch(...){}
if(result->info.find(L"DSM: —")==0){try{auto q=nas.req("query.cgi",{{"api","SYNO.API.Info"},{"version","1"},{"method","query"},{"query","SYNO.DSM.Info,SYNO.Core.System,SYNO.Core.System.Info"}});for(const string api:{string("SYNO.DSM.Info"),string("SYNO.Core.System"),string("SYNO.Core.System.Info")}){if(!q.contains(api))continue;for(const string method:{string("getinfo"),string("info"),string("get")}){try{auto j=nas.req(q.at(api).value("path",string{}),{{"api",api},{"version","1"},{"method",method},{"_sid",nas.sid}});string ver;for(const string key:{string("version_string"),string("firmware_ver"),string("productversion"),string("version")}){if(j.contains(key)&&j.at(key).is_string()){ver=j.at(key).get<string>();if(!ver.empty()&&ver!="—")break;}}if(!ver.empty()&&ver!="—"){result->info.replace(5,1,w(ver));break;}}catch(...){}}if(result->info.find(L"DSM: —")!=0)break;}}catch(...){}}
try{auto q=nas.req("query.cgi",{{"api","SYNO.API.Info"},{"version","1"},{"method","query"},{"query","SYNO.DSM.Info,SYNO.Core.System"}});for(const string api:{string("SYNO.DSM.Info"),string("SYNO.Core.System")}){try{if(!q.contains(api))continue;auto j=nas.req(q.at(api).value("path",string{}),{{"api",api},{"version","1"},{"method",api=="SYNO.DSM.Info"?"getinfo":"info"},{"_sid",nas.sid}});auto model=j.value("model",string{});if(model.empty())model=j.value("model_name",string{});if(!model.empty()){result->info=L"Synology "+w(model)+L" | "+result->info;break;}}catch(...){}}}catch(...){}
}catch(const exception& e){result->error=w(e.what());}wipe(c);wipe(d);if(!PostMessageW(win,MONITOR_DONE,0,(LPARAM)result))delete result;});}catch(...){monitorBusy=false;}wipe(c);wipe(d);}
void dmMenu(){dmCaptureChecks();vector<string> ids;vector<int> indexes;for(int i=0;i<ListView_GetItemCount(monitorText);++i){if(!ListView_GetCheckState(monitorText,i))continue;LVITEMW item{};item.mask=LVIF_PARAM;item.iItem=i;if(ListView_GetItem(monitorText,&item)&&item.lParam>=0&&size_t(item.lParam)<dmTasks.size()){indexes.push_back((int)item.lParam);ids.push_back(dmTasks[item.lParam].id);}}HMENU menu=CreatePopupMenu();UINT flags=MF_STRING|((ids.empty()||monitorBusy)?MF_GRAYED:0);AppendMenuW(menu,flags,1,tr(L"Wstrzymaj",L"Pause"));AppendMenuW(menu,flags,2,tr(L"Wznów",L"Resume"));AppendMenuW(menu,flags,3,tr(L"Usuń zadania",L"Delete tasks"));AppendMenuW(menu,MF_STRING|(monitorBusy?MF_GRAYED:0),4,tr(L"Usuń ukończone",L"Delete finished"));AppendMenuW(menu,flags,5,tr(L"Szczegóły",L"Details"));AppendMenuW(menu,MF_STRING,6,tr(L"Odśwież",L"Refresh"));AppendMenuW(menu,MF_SEPARATOR,0,nullptr);AppendMenuW(menu,MF_STRING,7,tr(L"Przywróć szerokości kolumn",L"Reset column widths"));AppendMenuW(menu,MF_STRING,8,tr(L"Zaznacz wszystkie widoczne",L"Check all visible"));AppendMenuW(menu,MF_STRING,9,tr(L"Odznacz wszystkie",L"Uncheck all"));POINT pt;GetCursorPos(&pt);int cmd=TrackPopupMenu(menu,TPM_RETURNCMD|TPM_RIGHTBUTTON,pt.x,pt.y,0,win,nullptr);DestroyMenu(menu);if(cmd==8||cmd==9){if(cmd==9)dmChecked.clear();for(int i=0;i<ListView_GetItemCount(monitorText);++i){ListView_SetCheckState(monitorText,i,cmd==8);}dmCaptureChecks();return;}if(cmd==7){dmResetColumns();return;}if(cmd==6){refreshMonitor({},{},true);return;}if(cmd==5&&!ids.empty()){auto found=find_if(dmTasks.begin(),dmTasks.end(),[&](const auto& t){return t.id==ids[0];});if(found==dmTasks.end())return;auto& t=*found;wstring detail;for(int i=0;i<8;i++)detail+=dmCell(t,i)+L"\r\n";detail+=t.destination;notice(win,detail.c_str(),tr(L"Szczegóły zadania",L"Task details"),false);return;}if(cmd==4){ids.clear();for(auto& t:dmTasks)if(t.status=="finished")ids.push_back(t.id);}if(ids.empty())return;if(cmd==3||cmd==4){if(MessageBoxW(win,tr(L"Usunąć wybrane zadania z Download Station?",L"Delete selected Download Station tasks?"),L"Download Station",MB_YESNO|MB_ICONWARNING|MB_DEFBUTTON2)!=IDYES)return;refreshMonitor("delete",ids);}else if(cmd==1||cmd==2)refreshMonitor(cmd==1?"pause":"resume",ids);}
int px(int n);
void start(vector<wstring> only={}){if(busy){cancelRequested=true;return;}if(only.empty())importLinks();if(only.empty()&&!text(links).empty()){notice(win,tr(L"Nieprawidłowy link w polu wprowadzania.",L"Invalid link in the input field."),tr(L"Linki",L"Links"));return;}auto a=text(url),b=text(user),c=text(pass),d=text(otp);auto l=only.empty()?getlinks():only;auto f=only.empty()?paths:vector<fs::path>{};if(a.empty()||b.empty()||c.empty()){notice(win,tr(L"Uzupełnij dane połączenia w ustawieniach NAS.",L"Enter connection details in NAS Settings."),tr(L"Brak konfiguracji NAS",L"NAS not configured"));SendMessageW(win,WM_COMMAND,12,0);return;}if(l.empty()&&f.empty()){notice(win,tr(L"Dodaj link lub plik .torrent.",L"Add a link or .torrent file."),tr(L"Brak pozycji",L"No items"));return;}save();bool ins=tick(insecure),fb=tick(fallback);busy=true;trayError=false;trayUpdate();cancelRequested=false;SetWindowTextW(sendbtn,tr(L"Anuluj",L"Cancel"));SendMessage(progress,PBM_SETMARQUEE,TRUE,30);try{worker=thread([=]() mutable {auto r=new Result;r->total=l.size()+f.size();try{NAS nas(a,ins);nas.loadPreferences(config,a);post(tr("Logowanie do NAS…","Logging in to NAS…"));nas.login(u(b),u(c),u(d));post(tr("Zalogowano.","Logged in."));for(auto&s:l)try{if(cancelRequested)break;auto via=nas.uri(u(s));r->links.insert(s);post("[OK] "+logAddress(u(s))+logVia(via));}catch(const exception&e){post(string(tr("[BŁĄD] ","[ERROR] "))+logAddress(u(s))+" — "+e.what());}for(auto&p:f)try{if(cancelRequested)break;string via;try{via=nas.file(p);}catch(const Unsupported&){if(!fb||cancelRequested)throw;nas.uri(magnet(readfile(p)));via="magnet";}r->files.insert(p);post(string(tr("[OK] plik: ","[OK] file: "))+u(p.filename().wstring())+logVia(via));}catch(const exception&e){post(string(tr("[BŁĄD] ","[ERROR] "))+u(p.filename().wstring())+" — "+e.what());}}catch(const exception&e){post(string(tr("[BŁĄD] ","[ERROR] "))+e.what());}post(tr("Zakończono: ","Completed: ")+to_string(r->links.size()+r->files.size())+tr(" z "," of ")+to_string(l.size()+f.size()));wipe(c);wipe(d);if(!PostMessage(win,DONE,0,(LPARAM)r))delete r;});}catch(const exception& e){busy=false;SetWindowTextW(sendbtn,tr(L"Wyślij do NAS",L"Send to NAS"));SendMessage(progress,PBM_SETMARQUEE,FALSE,0);log(w(e.what()));}wipe(c);wipe(d);}
int px(int n){return scalePercent?MulDiv(n,scalePercent,100):MulDiv(n,dpi,96);}

COLORREF borderColor(){static const COLORREF colors[]={RGB(96,37,37),RGB(48,48,48),RGB(89,64,73),RGB(48,72,91),RGB(59,66,73),RGB(69,72,84),RGB(204,204,204),RGB(104,69,104)};return colors[themeIndex];}
__declspec(noinline) void frame(HDC dc,RECT r,COLORREF color){auto b=CreateSolidBrush(color);FrameRect(dc,&r,b);DeleteObject(b);}
__declspec(noinline) void fill(HDC dc,RECT r,COLORREF color){auto b=CreateSolidBrush(color);FillRect(dc,&r,b);DeleteObject(b);}
// Paint the same gradient in child coordinates as in the main window.
void childBackground(HWND h,HDC dc,RECT r){
 POINT origin{0,0}; MapWindowPoints(h,GetParent(h),&origin,1); RECT parent{}; GetClientRect(GetParent(h),&parent);
 int height=(int)(std::max)(1L,parent.bottom); auto &p=pal();
 for(int y=r.top;y<r.bottom;++y){int at=(std::max)(0,(std::min)(height, int(origin.y)+y)); at=at/4*4; RECT band{r.left,y,r.right,y+1}; fill(dc,band,blend(p.bg,p.bottom,at,height));}
}
__declspec(noinline) void stroke3(HDC dc,COLORREF color,int width,int x1,int y1,int x2,int y2,int x3,int y3){auto pen=CreatePen(PS_SOLID,width,color);if(!pen)return;auto old=SelectObject(dc,pen);MoveToEx(dc,x1,y1,nullptr);LineTo(dc,x2,y2);LineTo(dc,x3,y3);SelectObject(dc,old);DeleteObject(pen);}
__declspec(noinline) void comboArrow(HDC dc,int x,int y,COLORREF color){int dx=px(4),dy=px(2);stroke3(dc,color,1,x-dx,y-dy,x,y+dy,x+dx,y-dy);}
__declspec(noinline) void rounded(HDC dc,RECT r,COLORREF bg,COLORREF edge){auto b=CreateSolidBrush(bg);auto pen=CreatePen(PS_SOLID,1,edge);auto ob=SelectObject(dc,b);auto op=SelectObject(dc,pen);RoundRect(dc,r.left,r.top,r.right,r.bottom,px(8),px(8));SelectObject(dc,ob);SelectObject(dc,op);DeleteObject(b);DeleteObject(pen);}
bool nativeScroll=false;
bool darkScrollSupported(){static int v=-1;if(v<0){v=0;typedef LONG(WINAPI* RtlVer)(OSVERSIONINFOW*);auto f=reinterpret_cast<RtlVer>(reinterpret_cast<void*>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"),"RtlGetVersion")));OSVERSIONINFOW o{};o.dwOSVersionInfoSize=sizeof(o);if(f&&f(&o)==0&&o.dwMajorVersion>=10&&o.dwBuildNumber>=18362)v=1;}return v==1;}
bool scrollHost(HWND h){return h&&(h==monitorText||h==queueList||h==logbox||h==links);}
// Keep native scrollbar input, but paint its non-client appearance.
void paintScroll(HWND h,HDC dc){
 SCROLLBARINFO si{sizeof(si)}; if(!GetScrollBarInfo(h,OBJID_VSCROLL,&si)|| (si.rgstate[0]&STATE_SYSTEM_INVISIBLE))return;
 RECT wr{};GetWindowRect(h,&wr);RECT r=si.rcScrollBar;OffsetRect(&r,-wr.left,-wr.top);if(r.right<=r.left||r.bottom<=r.top)return;
 auto &p=pal();fill(dc,r,p.field);int a=si.dxyLineButton;int x=(r.left+r.right)/2;
 for(int i=0;i<2;++i){int y=i?r.bottom-a/2:r.top+a/2;int k=px(3);stroke3(dc,p.value,1,x-k,y+(i?-k:k),x,y+(i?k:-k),x+k,y+(i?-k:k));}
 if(!(si.rgstate[3]&STATE_SYSTEM_UNAVAILABLE)&&si.xyThumbBottom>si.xyThumbTop){RECT thumb{r.left+2,r.top+si.xyThumbTop,r.right-2,r.top+si.xyThumbBottom};rounded(dc,thumb,p.button,borderColor());}
}
// Horizontal scrollbar in the same style, plus the corner square when both bars are visible.
void paintHScroll(HWND h,HDC dc){
 SCROLLBARINFO si{sizeof(si)}; if(!GetScrollBarInfo(h,OBJID_HSCROLL,&si)||(si.rgstate[0]&STATE_SYSTEM_INVISIBLE))return;
 RECT wr{};GetWindowRect(h,&wr);RECT r=si.rcScrollBar;OffsetRect(&r,-wr.left,-wr.top);if(r.right<=r.left||r.bottom<=r.top)return;
 auto &p=pal();fill(dc,r,p.field);int a=si.dxyLineButton;int y=(r.top+r.bottom)/2;int k=px(3);
 for(int i=0;i<2;++i){int x=i?r.right-a/2:r.left+a/2;stroke3(dc,p.value,1,x+(i?-k:k),y-k,x+(i?k:-k),y,x+(i?-k:k),y+k);}
 if(!(si.rgstate[3]&STATE_SYSTEM_UNAVAILABLE)&&si.xyThumbBottom>si.xyThumbTop){RECT thumb{r.left+si.xyThumbTop,r.top+2,r.left+si.xyThumbBottom,r.bottom-2};rounded(dc,thumb,p.button,borderColor());}
 SCROLLBARINFO vi{sizeof(vi)};if(GetScrollBarInfo(h,OBJID_VSCROLL,&vi)&&!(vi.rgstate[0]&STATE_SYSTEM_INVISIBLE)){RECT v=vi.rcScrollBar;OffsetRect(&v,-wr.left,-wr.top);RECT c{v.left,r.top,v.right,r.bottom};fill(dc,c,p.field);}
}
__declspec(noinline) void checkGlyph(HDC dc,RECT r,bool checked){auto &p=pal();fill(dc,r,checked?p.accent:p.field);frame(dc,r,checked?p.value:borderColor());if(checked){int x=r.left,y=r.top,w=r.right-x;stroke3(dc,RGB(255,255,255),(std::max)(1,px(2)),x+w/5,y+w/2,x+w*2/5,y+w*3/4,x+w*4/5,y+w/4);}}
struct HeaderColors { COLORREF address,account,version,muted,green,yellow,orange,red; };
const HeaderColors& headerColors(){
 static const HeaderColors colors[]={
 {RGB(139,190,235),RGB(239,190,125),RGB(205,167,235),RGB(190,174,171),RGB(128,214,160),RGB(240,205,105),RGB(246,159,98),RGB(255,123,128)},
 {RGB(145,198,240),RGB(230,192,128),RGB(190,170,235),RGB(165,165,165),RGB(128,214,160),RGB(240,205,105),RGB(246,159,98),RGB(255,123,128)},
 {RGB(140,191,229),RGB(230,192,128),RGB(182,160,223),RGB(164,154,150),RGB(128,214,160),RGB(230,192,128),RGB(237,155,98),RGB(239,115,115)},
 {RGB(143,205,235),RGB(236,210,145),RGB(190,180,244),RGB(170,185,203),RGB(128,224,177),RGB(245,214,120),RGB(250,170,110),RGB(255,137,145)},
 {RGB(143,205,235),RGB(236,210,145),RGB(190,180,244),RGB(175,181,190),RGB(128,224,177),RGB(245,214,120),RGB(250,170,110),RGB(255,137,145)},
 {RGB(155,205,250),RGB(240,210,145),RGB(200,185,250),RGB(180,182,193),RGB(139,225,177),RGB(245,214,120),RGB(250,170,110),RGB(255,137,145)},
 {RGB(0,83,145),RGB(125,76,0),RGB(92,55,155),RGB(92,92,92),RGB(0,110,57),RGB(125,91,0),RGB(165,70,0),RGB(177,25,40)},
 {RGB(145,198,245),RGB(242,200,140),RGB(200,172,245),RGB(181,157,184),RGB(128,214,160),RGB(240,205,105),RGB(246,159,98),RGB(255,123,128)}
 };return colors[themeIndex];
}
void headerRuns(HDC dc,RECT r,const vector<pair<wstring,COLORREF>>& runs){
 for(const auto& part:runs){if(part.first.empty())continue;if(r.left>=r.right)break;SIZE sz{};GetTextExtentPoint32W(dc,part.first.c_str(),(int)part.first.size(),&sz);SetTextColor(dc,part.second);RECT piece=r;DrawTextW(dc,part.first.c_str(),(int)part.first.size(),&piece,DT_SINGLELINE|DT_NOPREFIX|DT_END_ELLIPSIS);if(sz.cx>=r.right-r.left)break;r.left+=sz.cx;}
 SetTextColor(dc,pal().fg);
}
void headerFields(HDC dc,RECT r,const wstring& value,bool connection){const auto& c=headerColors();vector<pair<wstring,COLORREF>> runs;size_t pos=0;int index=0;while(pos<value.size()){auto end=value.find(L" | ",pos);auto field=value.substr(pos,end==wstring::npos?wstring::npos:end-pos);auto colon=field.find(L": ");if(colon!=wstring::npos){runs.push_back({field.substr(0,colon+2),pal().fg});runs.push_back({field.substr(colon+2),connection?(index==0?c.address:c.account):c.version});}else runs.push_back({field,pal().fg});if(end==wstring::npos)break;runs.push_back({L" | ",pal().fg});pos=end+3;++index;}headerRuns(dc,r,runs);}
void headerDisk(HDC dc,RECT r,const wstring& value){auto colon=value.find(L": "),slash=value.find(L" / ");if(colon==wstring::npos||slash==wstring::npos||slash<colon+2){headerRuns(dc,r,{{value,pal().fg}});return;}const auto& c=headerColors();auto it=headerFreeRatio.find(value.substr(0,colon));COLORREF freeColor=pal().fg;if(it!=headerFreeRatio.end()){double f=it->second;freeColor=f<0.05?c.red:f<0.10?c.orange:f<=0.25?c.yellow:c.green;}headerRuns(dc,r,{{value.substr(0,colon+2),pal().fg},{value.substr(colon+2,slash-colon-2),freeColor},{L" / ",pal().fg},{value.substr(slash+3),c.muted}});}
LRESULT CALLBACK polish(HWND h,UINT m,WPARAM wp,LPARAM lp,UINT_PTR kind,DWORD_PTR rich){
 if((kind==2||kind==5||kind==6||kind==3) && m==WM_ERASEBKGND)return 1;
 if(m==WM_NCDESTROY){RemoveWindowSubclass(h,polish,kind);return DefSubclassProc(h,m,wp,lp);}
 if(m==WM_SETFOCUS||m==WM_KILLFOCUS||m==BM_SETCHECK||m==BM_SETSTATE||m==WM_ENABLE||m==WM_SETTEXT||m==CB_SETCURSEL){auto v=DefSubclassProc(h,m,wp,lp);InvalidateRect(h,nullptr,TRUE);RedrawWindow(h,nullptr,nullptr,RDW_INVALIDATE|RDW_FRAME);return v;}
 if(kind==1 && h==queueList && m==WM_MOUSEMOVE){LVHITTESTINFO hit{};hit.pt={GET_X_LPARAM(lp),GET_Y_LPARAM(lp)};int row=ListView_HitTest(h,&hit);int old=(int)(INT_PTR)GetPropW(h,L"NASrow")-1;if(row!=old){SetPropW(h,L"NASrow",(HANDLE)(INT_PTR)(row+1));InvalidateRect(h,nullptr,FALSE);}TRACKMOUSEEVENT t{sizeof(t),TME_LEAVE,h,0};TrackMouseEvent(&t);}
 if(kind==1 && h==queueList && m==WM_MOUSELEAVE){RemovePropW(h,L"NASrow");InvalidateRect(h,nullptr,FALSE);}
 // RichEdit has no native border: reserve a one-pixel non-client edge.
 if(kind==1 && rich && m==WM_NCCALCSIZE){auto v=DefSubclassProc(h,m,wp,lp);RECT* r=wp?&reinterpret_cast<NCCALCSIZE_PARAMS*>(lp)->rgrc[0]:reinterpret_cast<RECT*>(lp);if(r)InflateRect(r,-1,-1);return v;}
 if(kind==1 && rich && (m==WM_SIZE||m==WM_SETFONT)){auto v=DefSubclassProc(h,m,wp,lp);RECT r{};GetClientRect(h,&r);int margin=px(5);if(r.right>2*margin && r.bottom>2*margin){InflateRect(&r,-margin,-margin);SendMessageW(h,EM_SETRECT,0,reinterpret_cast<LPARAM>(&r));}return v;}
 // Download Station: leave scrollbar tracking and painting to the native ListView.
 if(kind==1 && h==monitorText && (m==WM_HSCROLL||m==WM_VSCROLL||m==WM_MOUSEWHEEL||m==WM_NCLBUTTONUP||m==WM_CAPTURECHANGED||m==WM_LBUTTONUP||m==WM_KEYUP))return DefSubclassProc(h,m,wp,lp);
 if(kind==1 && (m==WM_NCPAINT||m==WM_NCACTIVATE||m==WM_PAINT||m==WM_PRINT)){auto v=DefSubclassProc(h,m,wp,lp);HDC dc=GetWindowDC(h);if(dc){RECT r;GetWindowRect(h,&r);OffsetRect(&r,-r.left,-r.top);frame(dc,r,GetFocus()==h?pal().value:borderColor());if(!nativeScroll){if(GetWindowLongPtrW(h,GWL_STYLE)&WS_VSCROLL)paintScroll(h,dc);if(GetWindowLongPtrW(h,GWL_STYLE)&WS_HSCROLL)paintHScroll(h,dc);}ReleaseDC(h,dc);}return v;}
 if(kind==1 && (m==WM_VSCROLL||m==WM_MOUSEWHEEL||m==WM_KEYUP||m==WM_LBUTTONUP||m==EM_LINESCROLL||m==EM_SCROLLCARET||m==EM_REPLACESEL||m==WM_CHAR||m==WM_PASTE||m==WM_CUT||m==WM_NCLBUTTONUP||m==WM_CAPTURECHANGED)){auto v=DefSubclassProc(h,m,wp,lp);RedrawWindow(h,nullptr,nullptr,RDW_INVALIDATE|RDW_FRAME);return v;}
 if(kind==5 && (h==nasSummary||h==nasSummaryUser) && m==WM_SETCURSOR){SetCursor(LoadCursor(nullptr,IDC_HAND));return TRUE;}
 if(kind==5 && m==WM_PAINT){PAINTSTRUCT ps;HDC dc=BeginPaint(h,&ps);RECT r;GetClientRect(h,&r);if(GetDlgCtrlID(h)==17){fill(dc,r,borderColor());EndPaint(h,&ps);return 0;}childBackground(h,dc,r);auto old=SelectObject(dc,font);SetBkMode(dc,TRANSPARENT);SetTextColor(dc,pal().fg);auto t=text(h);if(h==nasSummary){drawIcon(dc,12,px(8),px(12),px(34),pal().value);r.left+=px(52);HFONT heading=CreateFontW(-px(19),0,0,0,FW_SEMIBOLD,FALSE,FALSE,FALSE,DEFAULT_CHARSET,0,0,ANTIALIASED_QUALITY,0,L"Segoe UI");if(heading)SelectObject(dc,heading);RECT line=r;line.top+=px(5);line.bottom=line.top+px(25);auto name=headerModel.empty()?wstring(L"Synology NAS"):headerModel;DrawTextW(dc,name.c_str(),-1,&line,DT_SINGLELINE|DT_NOPREFIX|DT_END_ELLIPSIS);SelectObject(dc,font);line.top+=px(26);line.bottom+=px(26);auto connection=t+L" | "+text(nasSummaryUser);headerFields(dc,line,connection,true);if(heading)DeleteObject(heading);}else if(h==dmInfo){r.left+=px(52);RECT line=r;line.bottom=line.top+px(20);auto sys=headerSystem.empty()?t:headerSystem;headerFields(dc,line,sys,false);line.top+=px(21);line.bottom+=px(21);auto split=headerStorage.find(L'\n');auto first=headerStorage.substr(0,split);headerDisk(dc,line,first);if(split!=wstring::npos){line.top+=px(21);line.bottom+=px(21);auto second=headerStorage.substr(split+1);for(auto& ch:second)if(ch==L'\n')ch=L' ';headerDisk(dc,line,second);}}else DrawTextW(dc,t.c_str(),-1,&r,DT_LEFT|DT_SINGLELINE|DT_NOPREFIX|DT_END_ELLIPSIS);SelectObject(dc,old);EndPaint(h,&ps);return 0;}
 if(kind==6 && m==PBM_SETMARQUEE){if(wp)SetTimer(h,1,30,nullptr);else KillTimer(h,1);InvalidateRect(h,nullptr,FALSE);return TRUE;}
 if(kind==6 && m==WM_TIMER){InvalidateRect(h,nullptr,FALSE);return 0;}
 if(kind==6 && m==WM_PAINT){PAINTSTRUCT ps;HDC dc=BeginPaint(h,&ps);RECT r;GetClientRect(h,&r);fill(dc,r,pal().field);frame(dc,r,borderColor());if(busy){InflateRect(&r,-2,-2);int width=r.right-r.left;int bar=(std::max)(1,width/4);int x=int((GetTickCount64()/8)%(width+bar))-bar;RECT segment{(std::max)(r.left,r.left+x),r.top,(std::min)(r.right,r.left+x+bar),r.bottom};if(segment.right>segment.left)fill(dc,segment,pal().accent);}EndPaint(h,&ps);return 0;}
 if(kind==2 && m==WM_PAINT){PAINTSTRUCT ps;HDC dc=BeginPaint(h,&ps);RECT r;GetClientRect(h,&r);auto &p=pal();childBackground(h,dc,r);int size=px(14),y=(r.bottom-size)/2;RECT c{0,y,size,y+size};checkGlyph(dc,c,tick(h));auto old=SelectObject(dc,font);SetBkMode(dc,TRANSPARENT);SetTextColor(dc,IsWindowEnabled(h)?p.fg:blend(p.fg,p.bg,1,2));r.left=size+px(6);auto t=text(h);DrawTextW(dc,t.c_str(),-1,&r,DT_SINGLELINE|DT_VCENTER);if(GetFocus()==h)frame(dc,r,p.value);SelectObject(dc,old);EndPaint(h,&ps);return 0;}
 if(kind==3 && m==WM_PAINT){PAINTSTRUCT ps;HDC dc=BeginPaint(h,&ps);RECT r;GetClientRect(h,&r);auto &p=pal();fill(dc,r,p.field);frame(dc,r,GetFocus()==h?p.value:borderColor());int edge=r.right-px(24);RECT arrow{edge,1,r.right-1,r.bottom-1};fill(dc,arrow,p.button);int x=(arrow.left+arrow.right)/2,y=r.bottom/2;comboArrow(dc,x,y,p.value);auto old=SelectObject(dc,font);SetBkMode(dc,TRANSPARENT);SetTextColor(dc,p.value);r.left+=px(5);r.right=edge-px(3);auto t=text(h);int index=(int)SendMessageW(h,CB_GETCURSEL,0,0);if(index>=0){int len=(int)SendMessageW(h,CB_GETLBTEXTLEN,index,0);if(len>=0){wstring item(len+1,L'\0');SendMessageW(h,CB_GETLBTEXT,index,(LPARAM)item.data());item.resize(len);t=item;}}DrawTextW(dc,t.c_str(),-1,&r,DT_SINGLELINE|DT_VCENTER|DT_END_ELLIPSIS);SelectObject(dc,old);EndPaint(h,&ps);return 0;}
 return DefSubclassProc(h,m,wp,lp);
}

void drawIcon(HDC dc,int id,int x,int y,int size,COLORREF color){
 using namespace Gdiplus; Graphics g(dc);g.SetSmoothingMode(SmoothingModeAntiAlias);g.TranslateTransform((REAL)x,(REAL)y);g.ScaleTransform(size/24.0f,size/24.0f);Pen pen(Color(255,GetRValue(color),GetGValue(color),GetBValue(color)),1.7f);pen.SetLineJoin(LineJoinRound);pen.SetStartCap(LineCapRound);pen.SetEndCap(LineCapRound);
 auto line=[&](REAL a,REAL b,REAL c,REAL d){g.DrawLine(&pen,a,b,c,d);};auto rect=[&](REAL a,REAL b,REAL c,REAL d){g.DrawRectangle(&pen,a,b,c,d);};auto circle=[&](REAL a,REAL b,REAL c){g.DrawEllipse(&pen,a-c,b-c,2*c,2*c);};
 switch(id){case 12:rect(3,3,18,7);rect(3,14,18,7);line(6,6,8,6);line(6,17,8,17);break;
 case 9:circle(12,12,7);circle(12,12,3);for(int i=0;i<8;i++){double a=i*3.141592653589793/4;line(12+7*cos(a),12+7*sin(a),12+10*cos(a),12+10*sin(a));}break;
 case 4:rect(5,5,14,16);rect(9,2,6,5);line(9,12,15,12);line(9,16,15,16);break;
 case 6:g.DrawArc(&pen,2.f,8.f,12.f,12.f,45.f,270.f);g.DrawArc(&pen,10.f,4.f,12.f,12.f,225.f,270.f);line(8,15,16,9);break;
 case 2:line(2,7,9,7);line(9,7,11,4);line(11,4,21,4);line(21,4,21,20);line(21,20,2,20);line(2,20,2,7);line(8,13,16,13);line(12,9,12,17);break;
 case 16:case 3:line(3,6,21,6);line(8,3,16,3);rect(6,6,12,15);line(10,10,10,17);line(14,10,14,17);break;
 case 1:line(12,3,12,15);line(7,8,12,3);line(17,8,12,3);line(3,14,3,21);line(3,21,21,21);line(21,21,21,14);break;
 case 11:case 13:case 101:line(5,12,10,17);line(10,17,20,6);break;
 case 102:line(12,2,22,21);line(22,21,2,21);line(2,21,12,2);line(12,8,12,14);circle(12,17,0.6f);break;
 case 103:circle(12,12,10);line(12,10,12,17);circle(12,6,0.6f);break;}
}
// Shared button content layout: measure with the actual control font.
void drawButtonContent(HWND button,HDC dc,RECT r,int iconId,COLORREF color){
    int saved=SaveDC(dc);
    HFONT actual=(HFONT)SendMessageW(button,WM_GETFONT,0,0);
    auto old=SelectObject(dc,actual?actual:font);
    SetBkMode(dc,TRANSPARENT); SetTextColor(dc,color);
    auto label=text(button);
    int width=(int)(r.right-r.left),height=(int)(r.bottom-r.top);
    int pad=px(4),available=(std::max)(0,width-2*pad);
    int n=iconId?(std::min)(px(16),(std::max)(0,height-2*pad)):0;
    if(n>available)n=0;
    int gap=n&&!label.empty()?px(6):0;
    if(available<n+gap+px(8)){n=0;gap=0;}
    int limit=(std::max)(0,available-n-gap);
    auto measure=[&](const wstring& t){SIZE z{};GetTextExtentPoint32W(dc,t.c_str(),(int)t.size(),&z);return (int)z.cx;};
    if(measure(label)>limit){
        const wstring ell=L"\u2026";
        while(!label.empty()&&measure(label+ell)>limit)label.pop_back();
        label=measure(ell)<=limit?label+ell:L"";
    }
    if(label.empty())gap=0;
    int tw=measure(label),x=r.left+(width-n-gap-tw)/2;
    IntersectClipRect(dc,r.left,r.top,r.right,r.bottom);
    if(n)drawIcon(dc,iconId,x,r.top+(height-n)/2,n,color);
    if(!label.empty()){
        RECT tr{x+n+gap,r.top,x+n+gap+tw+1,r.bottom};
        DrawTextW(dc,label.c_str(),(int)label.size(),&tr,DT_LEFT|DT_VCENTER|DT_SINGLELINE|DT_NOPREFIX);
    }
    SelectObject(dc,old); if(saved)RestoreDC(dc,saved);
}
struct NoticeData{const wchar_t* message;bool warning;int bodyHeight;};
LRESULT CALLBACK noticeProc(HWND h,UINT m,WPARAM wp,LPARAM lp){
 if(m==WM_NCCREATE){SetWindowLongPtrW(h,GWLP_USERDATA,(LONG_PTR)((CREATESTRUCTW*)lp)->lpCreateParams);return DefWindowProcW(h,m,wp,lp);}
 auto data=(NoticeData*)GetWindowLongPtrW(h,GWLP_USERDATA);
 if(m==WM_CREATE){auto b=CreateWindowW(L"BUTTON",L"OK",WS_CHILD|WS_VISIBLE|WS_TABSTOP|BS_OWNERDRAW,px(300),px(12)+data->bodyHeight+px(12),px(108),px(30),h,(HMENU)101,GetModuleHandle(nullptr),nullptr);SendMessageW(b,WM_SETFONT,(WPARAM)font,TRUE);SetWindowSubclass(b,polish,4,0);return 0;}
 if(m==WM_DRAWITEM){auto d=(DRAWITEMSTRUCT*)lp;auto r=d->rcItem;auto &p=pal();COLORREF bg=p.button;if(d->itemState&ODS_SELECTED)bg=blend(bg,p.fg,1,5);childBackground(d->hwndItem,d->hDC,r);rounded(d->hDC,r,bg,borderColor());drawButtonContent(d->hwndItem,d->hDC,r,101,p.fg);return TRUE;}
 if(m==WM_ERASEBKGND)return 1;
 if(m==WM_PAINT){PAINTSTRUCT ps;auto dc=BeginPaint(h,&ps);RECT r;GetClientRect(h,&r);auto &p=pal();int height=(std::max)(1L,r.bottom);for(int y=0;y<height;y+=4){RECT band{0,y,r.right,(std::min)(height,y+4)};fill(dc,band,blend(p.bg,p.bottom,y,height));}if(data){int top=px(12),n=px(32);drawIcon(dc,data->warning?102:103,px(16),top+(data->bodyHeight-n)/2,n,p.value);RECT t{px(62),top,px(408),top+data->bodyHeight};auto old=SelectObject(dc,font);SetBkMode(dc,TRANSPARENT);SetTextColor(dc,p.fg);RECT measured=t;DrawTextW(dc,data->message,-1,&measured,DT_CALCRECT|DT_WORDBREAK|DT_NOPREFIX);t.top+=(std::max)(0L,(data->bodyHeight-(measured.bottom-measured.top))/2);DrawTextW(dc,data->message,-1,&t,DT_WORDBREAK|DT_NOPREFIX);SelectObject(dc,old);}EndPaint(h,&ps);return 0;}
 if(m==WM_CLOSE||(m==WM_COMMAND&&(LOWORD(wp)==101||LOWORD(wp)==IDCANCEL||LOWORD(wp)==IDOK))){DestroyWindow(h);return 0;}return DefWindowProcW(h,m,wp,lp);
}
void notice(HWND owner,const wchar_t* message,const wchar_t* title,bool warning){
 WNDCLASSW c{};c.lpfnWndProc=noticeProc;c.hInstance=GetModuleHandle(nullptr);c.lpszClassName=L"SendToNASNotice";c.hCursor=LoadCursor(nullptr,IDC_ARROW);c.hIcon=LoadIconW(c.hInstance,MAKEINTRESOURCEW(101));RegisterClassW(&c);
 HDC dc=GetDC(owner);auto old=SelectObject(dc,font);RECT measured{0,0,px(346),0};DrawTextW(dc,message,-1,&measured,DT_CALCRECT|DT_WORDBREAK|DT_NOPREFIX);SelectObject(dc,old);ReleaseDC(owner,dc);
 NoticeData data{message,warning,(std::max)(px(32),(int)measured.bottom)};RECT r{0,0,px(424),data.bodyHeight+px(66)};DWORD st=WS_CAPTION|WS_SYSMENU;DWORD ex=WS_EX_DLGMODALFRAME|(tick(topmost)?WS_EX_TOPMOST:0);AdjustWindowRectExForDpi(&r,st,FALSE,ex,dpi);RECT o;GetWindowRect(owner,&o);int width=r.right-r.left,height=r.bottom-r.top;auto h=CreateWindowExW(ex,c.lpszClassName,title,st,(o.left+o.right-width)/2,(o.top+o.bottom-height)/2,width,height,owner,nullptr,c.hInstance,&data);if(!h)return;SetWindowTextW(h,title);BOOL dark=themeIndex!=6;auto edge=borderColor();DwmSetWindowAttribute(h,20,&dark,sizeof(dark));DwmSetWindowAttribute(h,34,&edge,sizeof(edge));DwmSetWindowAttribute(h,35,&pal().bg,sizeof(COLORREF));DwmSetWindowAttribute(h,36,&pal().fg,sizeof(COLORREF));EnableWindow(owner,FALSE);ShowWindow(h,SW_SHOW);SetFocus(GetDlgItem(h,101));MSG msg{};while(IsWindow(h)){int result=GetMessageW(&msg,nullptr,0,0);if(result<=0){if(result==0)PostQuitMessage((int)msg.wParam);if(IsWindow(h))DestroyWindow(h);break;}if(msg.message==WM_KEYDOWN&&(msg.hwnd==h||IsChild(h,msg.hwnd))&&(msg.wParam==VK_RETURN||msg.wParam==VK_ESCAPE)){DestroyWindow(h);break;}if(!IsDialogMessageW(h,&msg)){TranslateMessage(&msg);DispatchMessageW(&msg);}}EnableWindow(owner,TRUE);SetActiveWindow(owner);
}

void updateChecks(HWND list){int n=px(16);auto images=ImageList_Create(n,n,ILC_COLOR32|ILC_MASK,2,0);HDC dc=GetDC(list),mem=CreateCompatibleDC(dc);for(int i=0;i<2;i++){auto bm=CreateCompatibleBitmap(dc,n,n);auto old=SelectObject(mem,bm);RECT r{0,0,n,n};fill(mem,r,pal().field);InflateRect(&r,1-px(2),1-px(2));checkGlyph(mem,r,i!=0);SelectObject(mem,old);ImageList_Add(images,bm,nullptr);DeleteObject(bm);}DeleteDC(mem);ReleaseDC(list,dc);auto old=ListView_SetImageList(list,images,LVSIL_STATE);if(old)ImageList_Destroy(old);}

int appliedFontPx=0, appliedFontTheme=-1;
const int dmDefaults[8]={280,100,85,85,85,115,115,70};
int dmWidths[8]={280,100,85,85,85,115,115,70};
int dmAppliedScale=0; bool dmColumnsReady=false,dmApplying=false;
int dmScale(){return scalePercent?scalePercent:MulDiv(dpi,100,96);}
void dmApplyWidths(){if(!monitorText||!dmColumnsReady)return;dmApplying=true;for(int i=0;i<8;i++)ListView_SetColumnWidth(monitorText,i,px(dmWidths[i]));dmAppliedScale=dmScale();dmApplying=false;}
void dmSaveColumns(){if(!dmColumnsReady||dmApplying||!monitorText)return;int order[8];if(dmAppliedScale==dmScale())for(int i=0;i<8;i++){int actual=ListView_GetColumnWidth(monitorText,i);if(actual!=px(dmWidths[i]))dmWidths[i]=(std::max)(24,MulDiv(actual,100,dmScale()));}for(int i=0;i<8;i++)WritePrivateProfileStringW(L"Columns",(L"width"+to_wstring(i)).c_str(),to_wstring(dmWidths[i]).c_str(),config.c_str());if(ListView_GetColumnOrderArray(monitorText,8,order))for(int i=0;i<8;i++)WritePrivateProfileStringW(L"Columns",(L"order"+to_wstring(i)).c_str(),to_wstring(order[i]).c_str(),config.c_str());}
void dmLoadColumns(){int order[8];bool seen[8]={},valid=true;for(int i=0;i<8;i++){int v=GetPrivateProfileIntW(L"Columns",(L"width"+to_wstring(i)).c_str(),dmDefaults[i],config.c_str());dmWidths[i]=(v>=24&&v<=4000)?v:dmDefaults[i];order[i]=GetPrivateProfileIntW(L"Columns",(L"order"+to_wstring(i)).c_str(),i,config.c_str());if(order[i]<0||order[i]>=8||seen[order[i]])valid=false;else seen[order[i]]=true;}dmColumnsReady=true;dmApplyWidths();if(valid)ListView_SetColumnOrderArray(monitorText,8,order);}
void dmResetColumns(){for(int i=0;i<8;i++)dmWidths[i]=dmDefaults[i];dmApplyWidths();dmSaveColumns();}
void resizeUI(){
    if(dmColumnsReady&&dmAppliedScale!=dmScale())dmApplyWidths();
    RECT r{};GetClientRect(win,&r);
    int extra=(std::max)(0L,r.right-px(mainWidth)),tall=(std::max)(0L,r.bottom-px(mainHeight));
    HFONT old=nullptr;bool fontChanged=!font||appliedFontPx!=px(14)||appliedFontTheme!=themeIndex;
    if(fontChanged){
        old=font;font=CreateFontW(-px(14),0,0,0,FW_NORMAL,FALSE,FALSE,FALSE,DEFAULT_CHARSET,0,0,themeIndex==6?CLEARTYPE_QUALITY:ANTIALIASED_QUALITY,0,L"Segoe UI");
        if(!font){font=old;old=nullptr;fontChanged=false;}else{appliedFontPx=px(14);appliedFontTheme=themeIndex;}
    }
    for(auto& v:layout){
        int x=px(v.x),y=px(v.y),width=px(v.w),height=px(v.hgt);
        if(GetParent(v.h)==settings||GetParent(v.h)==nasSettings){
            MoveWindow(v.h,x,y,width,height,TRUE);
            if(fontChanged)SendMessage(v.h,WM_SETFONT,(WPARAM)font,TRUE);
            if(v.h==language||v.h==themeCombo||v.h==scaleCombo||v.h==clipMode||v.h==capacityCombo||v.h==capacityDigitsCombo){
                SendMessage(v.h,CB_SETITEMHEIGHT,0,px(23));SendMessage(v.h,CB_SETITEMHEIGHT,(WPARAM)-1,px(24));
            }
            continue;
        }
        int id=GetDlgCtrlID(v.h);
        if(v.h==nasSummary||v.h==nasSummaryUser||v.h==dmInfo||id==17||v.h==links||v.h==queueList||v.h==monitorText||v.h==logbox||v.h==progress)width+=extra;
        if(v.h==queueList||v.h==monitorText||v.h==logbox)height+=tall;
        if(id==4||id==6||id==16||id==523)x+=extra;
        if(id==202||id==3||v.h==sendbtn||v.h==progress||id==12||id==9)y+=tall;
        if(id==12||id==9){
            width=(px(516)+extra-px(8))/2;
            if(id==9)x=px(12)+width+px(8);
        }
        if(id>=520&&id<=522){
            int index=id-520,available=px(516)+extra-px(8);
            int start=available*index/3,finish=available*(index+1)/3;
            x=px(12)+start+px(4)*index;width=finish-start;
        }
        MoveWindow(v.h,x,y,width,height,TRUE);
        if(fontChanged)SendMessage(v.h,WM_SETFONT,(WPARAM)font,TRUE);
    }
    if(queueList){
        RECT lr{};GetClientRect(queueList,&lr);
        ListView_SetColumnWidth(queueList,0,(std::max)(px(40),(int)lr.right-px(4)));
        if(fontChanged)updateChecks(queueList);
    }
    if(fontChanged&&logbox)refreshLog();
    if(old)DeleteObject(old);
}
// Download Station: native ComboBox behavior, themed closed face only.
LRESULT CALLBACK dmComboFace(HWND h,UINT m,WPARAM wp,LPARAM lp,UINT_PTR id,DWORD_PTR){
 if(m==WM_NCDESTROY){RemoveWindowSubclass(h,dmComboFace,id);return DefSubclassProc(h,m,wp,lp);}
 auto result=DefSubclassProc(h,m,wp,lp);
 if(m==WM_PAINT){
  HDC dc=GetDC(h);if(!dc)return result;
  RECT r{};GetClientRect(h,&r);auto &p=pal();
  if(r.right>0&&r.bottom>0){
   fill(dc,r,p.field);frame(dc,r,GetFocus()==h?p.value:borderColor());
   int edge=(std::max)(1L,r.right-px(23));RECT arrow{edge,1,r.right-1,r.bottom-1};fill(dc,arrow,p.button);
   int x=(arrow.left+arrow.right)/2,y=r.bottom/2;comboArrow(dc,x,y,p.value);
   auto old=SelectObject(dc,font);SetBkMode(dc,TRANSPARENT);SetTextColor(dc,p.value);
   int index=(int)SendMessageW(h,CB_GETCURSEL,0,0);if(index>=0){int len=(int)SendMessageW(h,CB_GETLBTEXTLEN,index,0);if(len>=0){wstring t(len+1,L'\0');SendMessageW(h,CB_GETLBTEXT,index,(LPARAM)t.data());RECT label{px(5),1,edge-px(3),r.bottom-1};DrawTextW(dc,t.c_str(),-1,&label,DT_SINGLELINE|DT_VCENTER|DT_END_ELLIPSIS|DT_NOPREFIX);}}
   SelectObject(dc,old);
  }ReleaseDC(h,dc);
 }else if(m==CB_SETCURSEL||m==WM_SETFOCUS||m==WM_KILLFOCUS||m==WM_SETFONT||m==WM_SIZE||m==WM_LBUTTONUP||m==WM_KEYUP||m==CB_SHOWDROPDOWN){InvalidateRect(h,nullptr,FALSE);}
 return result;
}
HWND controlParent=nullptr; HWND ctl(const wchar_t*cls,const wchar_t*s,DWORD style,int x,int y,int width,int height,int id=0,DWORD ex=0){if(wcscmp(cls,L"BUTTON")==0 && (style&BS_TYPEMASK)!=BS_AUTOCHECKBOX)style=(style&~BS_TYPEMASK)|BS_OWNERDRAW;bool bordered=(ex&WS_EX_CLIENTEDGE)!=0;bool rich=wcscmp(cls,MSFTEDIT_CLASS)==0;if(bordered){ex&=~WS_EX_CLIENTEDGE;if(!rich)style|=WS_BORDER;}if(rich){style&=~WS_BORDER;ex&=~(WS_EX_CLIENTEDGE|WS_EX_STATICEDGE);}bool customProgress=wcscmp(cls,PROGRESS_CLASSW)==0;if(customProgress){ex=0;style=0;}auto h=CreateWindowExW(ex,customProgress?L"STATIC":cls,s,WS_CHILD|WS_VISIBLE|style,px(x),px(y),px(width),px(height),controlParent?controlParent:win,(HMENU)(INT_PTR)id,GetModuleHandle(nullptr),nullptr);layout.push_back({h,x,y,width,height,controlPage});if(wcscmp(cls,PROGRESS_CLASSW)==0){SetWindowLongPtrW(h,GWL_STYLE,GetWindowLongPtrW(h,GWL_STYLE)&~WS_BORDER);SetWindowPos(h,nullptr,0,0,0,0,SWP_NOMOVE|SWP_NOSIZE|SWP_NOZORDER|SWP_FRAMECHANGED);SetWindowSubclass(h,polish,6,0);}else if(wcscmp(cls,L"STATIC")==0)SetWindowSubclass(h,polish,5,0);else if(bordered){SetWindowSubclass(h,polish,1,rich?1:0);if(rich){SetWindowLongPtrW(h,GWL_STYLE,GetWindowLongPtrW(h,GWL_STYLE)&~WS_BORDER);SetWindowLongPtrW(h,GWL_EXSTYLE,GetWindowLongPtrW(h,GWL_EXSTYLE)&~(WS_EX_CLIENTEDGE|WS_EX_STATICEDGE));SetWindowPos(h,nullptr,0,0,0,0,SWP_NOMOVE|SWP_NOSIZE|SWP_NOZORDER|SWP_NOACTIVATE|SWP_FRAMECHANGED);}}else if(wcscmp(cls,L"BUTTON")==0)SetWindowSubclass(h,polish,(style&BS_TYPEMASK)==BS_AUTOCHECKBOX?2:4,0);else if(wcscmp(cls,L"COMBOBOX")==0 && id!=510 && id!=511)SetWindowSubclass(h,polish,3,0);static const struct { const wchar_t* pl; const wchar_t* en; } translations[]={{L"Adres DSM:",L"DSM address:"},{L"Użytkownik:",L"Username:"},{L"Hasło:",L"Password:"},{L"Kod 2FA:",L"2FA code:"},{L"Zapamiętaj hasło (DPAPI)",L"Remember password (DPAPI)"},{L"Nie weryfikuj certyfikatu SSL",L"Do not verify SSL certificate"},{L"Awaryjna konwersja torrent na magnet",L"Fallback: convert torrent to magnet"},{L"Motyw:",L"Theme:"},{L"Linki (jeden w wierszu)",L"Links (one per line)"},{L"Wklej ze schowka",L"Paste from clipboard"},{L"Dodaj linki",L"Add links"},{L"Pliki .torrent",L"Torrent files"},{L"Dodaj pliki…",L"Add files…"},{L"Usuń zaznaczone",L"Remove checked"},{L"Wyślij do NAS",L"Send to NAS"},{L"Dziennik",L"Log"},{L"Zawsze na wierzchu",L"Always on top"},{L"Język / Language:",L"Language / Język:"}};for(const auto& t:translations)if(wcscmp(s,t.pl)==0){captions.push_back({h,t.pl,t.en});break;}return h;}
LRESULT CALLBACK dmHeaderPaint(HWND h,UINT m,WPARAM wp,LPARAM lp,UINT_PTR id,DWORD_PTR data){
 if(m==WM_ERASEBKGND)return 1;
 if(m==WM_PAINT){PAINTSTRUCT ps{};HDC dc=BeginPaint(h,&ps);RECT area{};GetClientRect(h,&area);fill(dc,area,pal().button);auto old=SelectObject(dc,font);SetBkMode(dc,TRANSPARENT);SetTextColor(dc,pal().fg);
 for(int i=0;i<Header_GetItemCount(h);++i){RECT r{};Header_GetItemRect(h,i,&r);wchar_t label[128]{};HDITEMW item{};item.mask=HDI_TEXT;item.pszText=label;item.cchTextMax=128;Header_GetItem(h,i,&item);RECT edge=r;edge.left=edge.right-1;fill(dc,edge,borderColor());r.left+=px(5);r.right-=px(5);wstring t=label;if(i==dmSort)t+=dmAscending?L" ↑":L" ↓";DrawTextW(dc,t.c_str(),-1,&r,DT_SINGLELINE|DT_VCENTER|DT_END_ELLIPSIS|DT_NOPREFIX);}
 SelectObject(dc,old);EndPaint(h,&ps);return 0;}
 if(m==WM_LBUTTONUP){auto result=DefSubclassProc(h,m,wp,lp);dmSaveColumns();return result;}if(m==WM_NCDESTROY)RemoveWindowSubclass(h,dmHeaderPaint,id);
 return DefSubclassProc(h,m,wp,lp);
}
static void applyFrameColors(HWND h,BOOL d,COLORREF edge,COLORREF bg,COLORREF fg){DwmSetWindowAttribute(h,20,&d,sizeof(d));DwmSetWindowAttribute(h,34,&edge,sizeof(edge));DwmSetWindowAttribute(h,35,&bg,sizeof(bg));DwmSetWindowAttribute(h,36,&fg,sizeof(fg));}
void theme(){auto &p=pal();BOOL d=themeIndex!=6;nativeScroll=themeIndex==6||darkScrollSupported();auto old=brush,oldField=fieldBrush;brush=CreateSolidBrush(p.bg);fieldBrush=CreateSolidBrush(p.field);if(old)DeleteObject(old);if(oldField)DeleteObject(oldField);COLORREF edge=borderColor();applyFrameColors(win,d,edge,p.bg,p.fg);for(auto &v:layout){if(v.h==dmFilter||v.h==dmInterval)SetWindowTheme(v.h,nullptr,nullptr);else if(nativeScroll&&scrollHost(v.h))SetWindowTheme(v.h,themeIndex==6?L"Explorer":L"DarkMode_Explorer",nullptr);else SetWindowTheme(v.h,L"",L"");RedrawWindow(v.h,nullptr,nullptr,RDW_INVALIDATE|RDW_ERASE|RDW_FRAME);}if(queueList){ListView_SetBkColor(queueList,p.field);ListView_SetTextBkColor(queueList,p.field);ListView_SetTextColor(queueList,p.value);updateChecks(queueList);}if(monitorText){ListView_SetBkColor(monitorText,p.field);ListView_SetTextBkColor(monitorText,p.field);ListView_SetTextColor(monitorText,p.value);InvalidateRect(ListView_GetHeader(monitorText),nullptr,FALSE);}refreshLog();InvalidateRect(progress,nullptr,FALSE);InvalidateRect(win,nullptr,TRUE);for(HWND dialog:{settings,nasSettings})if(dialog){applyFrameColors(dialog,d,edge,p.bg,p.fg);InvalidateRect(dialog,nullptr,TRUE);}}
LRESULT CALLBACK proc(HWND h,UINT m,WPARAM wp,LPARAM lp);
void clipLanguage(){int i=(int)SendMessage(clipMode,CB_GETCURSEL,0,0);SendMessage(clipMode,CB_RESETCONTENT,0,0);for(auto t:{tr(L"Dodawaj do listy",L"Add to list"),tr(L"Pytaj przed dodaniem",L"Ask before adding"),tr(L"Wysyłaj do NAS",L"Send to NAS")})SendMessageW(clipMode,CB_ADDSTRING,0,(LPARAM)t);SendMessage(clipMode,CB_SETCURSEL,i>=0&&i<3?i:0,0);}
void refreshClip(){bool on=tick(clipEnable);if(on&&!clipListening){clipSequence=GetClipboardSequenceNumber();clipListening=AddClipboardFormatListener(win)!=FALSE;if(!clipListening){setChecked(clipEnable,false);log(tr(L"Błąd monitorowania schowka.",L"Clipboard monitoring failed."));}}else if(!on&&clipListening){RemoveClipboardFormatListener(win);clipListening=false;clipPending.clear();}for(HWND c:{clipMode,clipSound,clipLog})EnableWindow(c,clipListening);InvalidateRect(clipEnable,nullptr,TRUE);}
void sendCaptured(){if(busy||clipPending.empty())return;auto pending=std::move(clipPending);clipPending.clear();pending.erase(remove_if(pending.begin(),pending.end(),[](const wstring& v){return find(linkitems.begin(),linkitems.end(),v)==linkitems.end();}),pending.end());if(pending.empty())return;if(text(url).empty()||text(user).empty()||text(pass).empty()){log(tr(L"Schowek: brak konfiguracji NAS; linki pozostają na liście.",L"Clipboard: NAS not configured; links remain queued."));return;}start(pending);}
void captureClipboard(){if(shutdownRequested.load())return;if(!clipListening||clipPrompt)return;DWORD seq=GetClipboardSequenceNumber();if(seq==clipSequence)return;if(GetClipboardOwner()==win){clipSequence=seq;return;}static int retries=0;static DWORD retrySeq=0;if(retrySeq!=seq){retrySeq=seq;retries=0;}if(!OpenClipboard(win)){if(++retries<=10)SetTimer(win,78,100,nullptr);return;}retries=0;clipSequence=seq;wstring content;auto mem=GetClipboardData(CF_UNICODETEXT);if(mem){auto ptr=(const wchar_t*)GlobalLock(mem);if(ptr){size_t cap=(std::min)(GlobalSize(mem)/sizeof(wchar_t),size_t(1024*1024));size_t n=0;while(n<cap&&ptr[n])++n;content.assign(ptr,n);GlobalUnlock(mem);}}CloseClipboard();vector<wstring> found;for(auto& v:parseLinks(content))if(find(linkitems.begin(),linkitems.end(),v)==linkitems.end())found.push_back(v);if(found.empty())return;int mode=(int)SendMessage(clipMode,CB_GETCURSEL,0,0);if(mode==1){clipPrompt=true;auto msg=wstring(tr(L"Dodać linki ze schowka? Liczba: ",L"Add clipboard links? Count: "))+to_wstring(found.size());int answer=MessageBoxW(win,msg.c_str(),tr(L"Schowek",L"Clipboard"),MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2);clipPrompt=false;if(GetClipboardSequenceNumber()!=clipSequence)PostMessage(win,WM_CLIPBOARDUPDATE,0,0);if(answer!=IDYES)return;}for(auto& link:found){addlink(link);if(mode==2)clipPending.push_back(link);}if(tick(clipSound))MessageBeep(MB_OK);if(tick(clipLog))log(wstring(tr(L"Schowek: dodano linki: ",L"Clipboard: links added: "))+to_wstring(found.size()));trayUpdate();if(tick(trayOpts[4]))trayNotify(tr(L"Schowek",L"Clipboard"),wstring(tr(L"Dodano linki: ",L"Links added: "))+to_wstring(found.size()));if(mode==2)sendCaptured();}
// Move the proposed rectangle only, without resizing or recursively moving the window.
LONG snapDelta(LONG first,LONG second,LONG threshold){
    LONG a=std::abs(first),b=std::abs(second);
    if(a<=threshold&&a<=b)return first;
    if(b<=threshold)return second;
    return 0;
}
void snapWindow(HWND h,RECT& proposed){
    HMONITOR monitor=nullptr;
    POINT cursor{};
    if((GetKeyState(VK_LBUTTON)&0x8000)&&GetCursorPos(&cursor))
        monitor=MonitorFromPoint(cursor,MONITOR_DEFAULTTONEAREST);
    if(!monitor)monitor=MonitorFromRect(&proposed,MONITOR_DEFAULTTONEAREST);
    MONITORINFO mi{sizeof(mi)};
    if(!GetMonitorInfoW(monitor,&mi))return;
    RECT outer{},visible{},inset{};
    if(GetWindowRect(h,&outer)&&SUCCEEDED(DwmGetWindowAttribute(h,DWMWA_EXTENDED_FRAME_BOUNDS,&visible,sizeof(visible)))){
        inset={visible.left-outer.left,visible.top-outer.top,outer.right-visible.right,outer.bottom-visible.bottom};
    }
    LONG threshold=MulDiv(12,GetDpiForWindow(h),96);
    LONG dx=snapDelta(mi.rcWork.left-(proposed.left+inset.left),mi.rcWork.right-(proposed.right-inset.right),threshold);
    LONG dy=snapDelta(mi.rcWork.top-(proposed.top+inset.top),mi.rcWork.bottom-(proposed.bottom-inset.bottom),threshold);
    OffsetRect(&proposed,dx,dy);
}
// ---- LAN discovery of Synology NAS: mDNS (_diskstation._tcp), fallback TCP scan of local subnets ----
//MDNS_PARSER_BEGIN
struct MdnsHit{string instance;unsigned port=0;};
bool dnsName(const unsigned char* d,size_t n,size_t& pos,string& out){
    out.clear();size_t p=pos;bool jumped=false;int hops=0;
    while(true){
        if(p>=n)return false;
        unsigned len=d[p];
        if(len==0){if(!jumped)pos=p+1;return true;}
        if((len&0xC0)==0xC0){
            if(p+1>=n)return false;
            size_t ptr=size_t((len&0x3F)<<8)|d[p+1];
            if(!jumped)pos=p+2;
            jumped=true;
            if(++hops>16||ptr>=n)return false;
            p=ptr;continue;
        }
        if(len&0xC0)return false;
        if(p+1+len>n)return false;
        if(!out.empty())out+='.';
        out.append(reinterpret_cast<const char*>(d)+p+1,len);
        p+=1+len;
        if(out.size()>255)return false;
    }
}
vector<MdnsHit> parseMdns(const unsigned char* d,size_t n){
    vector<MdnsHit> hits;if(n<12)return hits;
    auto rd16=[&](size_t p){return unsigned(d[p]<<8|d[p+1]);};
    unsigned qd=rd16(4),an=rd16(6),ns=rd16(8),ar=rd16(10);size_t pos=12;string name;
    for(unsigned i=0;i<qd;++i){if(!dnsName(d,n,pos,name)||pos+4>n)return hits;pos+=4;}
    map<string,unsigned> ports;set<string> instances;
    auto lower=[](string s){for(auto& c:s)c=(char)tolower((unsigned char)c);return s;};
    const string svc="_diskstation._tcp.local";
    for(unsigned i=0;i<an+ns+ar;++i){
        if(!dnsName(d,n,pos,name)||pos+10>n)break;
        unsigned type=rd16(pos),len=rd16(pos+8);pos+=10;
        if(pos+len>n)break;
        if(type==12){
            string target;size_t q=pos;auto owner=lower(name);
            if(dnsName(d,n,q,target)&&owner.size()>=svc.size()&&owner.compare(owner.size()-svc.size(),svc.size(),svc)==0)instances.insert(target);
        }else if(type==33&&len>=6)ports[name]=rd16(pos+4);
        pos+=len;
    }
    for(auto& inst:instances){MdnsHit h;h.instance=inst;auto it=ports.find(inst);if(it!=ports.end())h.port=it->second;hits.push_back(h);}
    return hits;
}
string mdnsLabel(const string& inst){auto p=inst.find("._");return p==string::npos?inst:inst.substr(0,p);}
//MDNS_PARSER_END
#ifndef SIO_UDP_CONNRESET
#define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR,12)
#endif
struct NasFound{wstring name,host;unsigned port=5000;bool https=false;};
thread discoverWorker;bool discovering=false;HWND findBtn=nullptr;const UINT DISCOVER_DONE=WM_APP+91;
struct LocalIf{uint32_t ip;int prefix;};
using Target=pair<uint32_t,unsigned>;
vector<LocalIf> localInterfaces(){
    vector<LocalIf> out;ULONG size=16384;vector<unsigned char> buf;ULONG rc=ERROR_BUFFER_OVERFLOW;
    for(int attempt=0;attempt<3&&rc==ERROR_BUFFER_OVERFLOW;++attempt){
        buf.resize(size);
        rc=GetAdaptersAddresses(AF_INET,GAA_FLAG_SKIP_ANYCAST|GAA_FLAG_SKIP_MULTICAST|GAA_FLAG_SKIP_DNS_SERVER,nullptr,reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data()),&size);
    }
    if(rc!=NO_ERROR)return out;
    for(auto a=reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buf.data());a;a=a->Next){
        if(a->OperStatus!=IfOperStatusUp||a->IfType==IF_TYPE_SOFTWARE_LOOPBACK||a->IfType==IF_TYPE_TUNNEL)continue;
        for(auto ua=a->FirstUnicastAddress;ua;ua=ua->Next){
            if(!ua->Address.lpSockaddr||ua->Address.lpSockaddr->sa_family!=AF_INET)continue;
            auto sin=reinterpret_cast<sockaddr_in*>(ua->Address.lpSockaddr);
            uint32_t ip=ntohl(sin->sin_addr.s_addr);
            if((ip>>24)==127||(ip>>16)==0xA9FE)continue;
            out.push_back({ip,(int)ua->OnLinkPrefixLength});
        }
    }
    return out;
}
wstring ipText(uint32_t ip){return to_wstring(ip>>24)+L"."+to_wstring((ip>>16)&255)+L"."+to_wstring((ip>>8)&255)+L"."+to_wstring(ip&255);}
vector<Target> scanOpen(const vector<Target>& targets,int timeoutMs){
    struct Pending{SOCKET s;Target t;};
    vector<Pending> pending;vector<Target> open;
    for(auto& t:targets){
        if(shutdownRequested.load())break;
        SOCKET s=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);if(s==INVALID_SOCKET)continue;
        u_long nonblocking=1;ioctlsocket(s,FIONBIO,&nonblocking);
        sockaddr_in a{};a.sin_family=AF_INET;a.sin_addr.s_addr=htonl(t.first);a.sin_port=htons((u_short)t.second);
        int rc=::connect(s,reinterpret_cast<sockaddr*>(&a),sizeof(a));
        if(rc==0){open.push_back(t);closesocket(s);continue;}
        if(WSAGetLastError()!=WSAEWOULDBLOCK){closesocket(s);continue;}
        pending.push_back({s,t});
    }
    ULONGLONG end=GetTickCount64()+timeoutMs;
    while(!pending.empty()&&GetTickCount64()<end&&!shutdownRequested.load()){
        vector<WSAPOLLFD> fds(pending.size());
        for(size_t i=0;i<pending.size();++i){fds[i].fd=pending[i].s;fds[i].events=POLLWRNORM;fds[i].revents=0;}
        int ready=WSAPoll(fds.data(),(ULONG)fds.size(),100);
        if(ready<=0)continue;
        vector<Pending> rest;
        for(size_t i=0;i<pending.size();++i){
            if(fds[i].revents==0){rest.push_back(pending[i]);continue;}
            int err=0,len=sizeof(err);
            getsockopt(pending[i].s,SOL_SOCKET,SO_ERROR,reinterpret_cast<char*>(&err),&len);
            if((fds[i].revents&POLLWRNORM)&&err==0)open.push_back(pending[i].t);
            closesocket(pending[i].s);
        }
        pending.swap(rest);
    }
    for(auto& p:pending)closesocket(p.s);
    return open;
}
struct MdnsFound{uint32_t ip;string name;unsigned port;};
vector<MdnsFound> mdnsDiscover(const vector<LocalIf>& ifs){
    vector<SOCKET> socks;set<uint32_t> seen;
    for(auto& f:ifs){
        if(!seen.insert(f.ip).second)continue;
        SOCKET s=socket(AF_INET,SOCK_DGRAM,IPPROTO_UDP);if(s==INVALID_SOCKET)continue;
        sockaddr_in local{};local.sin_family=AF_INET;local.sin_addr.s_addr=htonl(f.ip);
        in_addr iface{};iface.s_addr=htonl(f.ip);
        DWORD off=0,bytes=0;WSAIoctl(s,SIO_UDP_CONNRESET,&off,sizeof(off),nullptr,0,&bytes,nullptr,nullptr);
        if(::bind(s,reinterpret_cast<sockaddr*>(&local),sizeof(local))!=0||setsockopt(s,IPPROTO_IP,IP_MULTICAST_IF,reinterpret_cast<const char*>(&iface),sizeof(iface))!=0){closesocket(s);continue;}
        socks.push_back(s);
    }
    map<uint32_t,MdnsFound> found;
    if(!socks.empty()){
        vector<unsigned char> q(12,0);q[5]=1;
        for(const char* label:{"_diskstation","_tcp","local"}){q.push_back((unsigned char)strlen(label));q.insert(q.end(),label,label+strlen(label));}
        q.push_back(0);q.push_back(0);q.push_back(12);q.push_back(0x80);q.push_back(1); // PTR, class IN with unicast-response bit
        sockaddr_in dst{};dst.sin_family=AF_INET;dst.sin_port=htons(5353);dst.sin_addr.s_addr=htonl(0xE00000FB);
        auto sendAll=[&]{for(auto s:socks)sendto(s,reinterpret_cast<const char*>(q.data()),(int)q.size(),0,reinterpret_cast<sockaddr*>(&dst),sizeof(dst));};
        sendAll();
        ULONGLONG start=GetTickCount64();bool resent=false;
        while(GetTickCount64()-start<2500&&!shutdownRequested.load()){
            if(!resent&&GetTickCount64()-start>800){sendAll();resent=true;}
            vector<WSAPOLLFD> fds(socks.size());
            for(size_t i=0;i<socks.size();++i){fds[i].fd=socks[i];fds[i].events=POLLRDNORM;fds[i].revents=0;}
            if(WSAPoll(fds.data(),(ULONG)fds.size(),100)<=0)continue;
            for(size_t i=0;i<socks.size();++i){
                if(!(fds[i].revents&POLLRDNORM))continue;
                unsigned char buf[9000];sockaddr_in from{};int fromLen=sizeof(from);
                int got=recvfrom(socks[i],reinterpret_cast<char*>(buf),sizeof(buf),0,reinterpret_cast<sockaddr*>(&from),&fromLen);
                if(got<=0)continue;
                uint32_t ip=ntohl(from.sin_addr.s_addr);
                for(auto& hit:parseMdns(buf,(size_t)got))found[ip]={ip,mdnsLabel(hit.instance),hit.port};
            }
        }
    }
    for(auto s:socks)closesocket(s);
    vector<MdnsFound> out;for(auto& item:found)out.push_back(item.second);
    return out;
}
bool isDsm(uint32_t ip,unsigned port){
    wstring address=wstring(port==5001?L"https://":L"http://")+ipText(ip)+L":"+to_wstring(port);
    try{
        NAS nas(address,true,true);
        auto info=nas.req("query.cgi",{{"api","SYNO.API.Info"},{"version","1"},{"method","query"},{"query","SYNO.API.Auth"}});
        return info.contains("SYNO.API.Auth");
    }catch(...){return false;}
}
vector<Target> subnetTargets(const vector<LocalIf>& ifs){
    set<Target> all;
    for(auto& f:ifs){
        int prefix=f.prefix<24?24:f.prefix;if(prefix>30)continue;
        uint32_t mask=~0u<<(32-prefix),net=f.ip&mask,broadcast=net|~mask;
        for(uint32_t host=net+1;host<broadcast;++host){if(host==f.ip)continue;all.insert({host,5000});all.insert({host,5001});}
    }
    return vector<Target>(all.begin(),all.end());
}
void discoverNas(){
    auto result=new vector<NasFound>;
    WSADATA wsa{};
    if(WSAStartup(MAKEWORD(2,2),&wsa)==0){
        try{
            auto ifs=localInterfaces();
            ULONGLONG deadline=GetTickCount64()+30000;
            map<uint32_t,string> names;
            set<pair<uint32_t,unsigned>> reported;
            auto verify=[&](const vector<Target>& targets){
                int checked=0;
                for(auto& t:scanOpen(targets,1500)){
                    if(shutdownRequested.load()||GetTickCount64()>deadline||checked>=20)break;
                    ++checked;
                    if(!isDsm(t.first,t.second)||!reported.insert(t).second)continue;
                    NasFound f;auto it=names.find(t.first);
                    f.name=it!=names.end()?w(it->second):wstring(L"Synology NAS");
                    f.host=ipText(t.first);f.port=t.second;f.https=t.second==5001;
                    result->push_back(f);
                }
            };
            set<Target> fromMdns;
            for(auto& m:mdnsDiscover(ifs)){
                names[m.ip]=m.name;
                for(unsigned port:{5000u,5001u,m.port})if(port)fromMdns.insert({m.ip,port});
            }
            if(!fromMdns.empty())verify(vector<Target>(fromMdns.begin(),fromMdns.end()));
            if(result->empty()&&!shutdownRequested.load())verify(subnetTargets(ifs));
        }catch(...){}
        WSACleanup();
    }
    sort(result->begin(),result->end(),[](const NasFound& a,const NasFound& b){return a.host!=b.host?a.host<b.host:a.port<b.port;});
    if(!PostMessageW(win,DISCOVER_DONE,0,(LPARAM)result))delete result;
}
void startDiscovery(){
    if(discovering)return;
    discovering=true;SetWindowTextW(findBtn,tr(L"Szukam…",L"Searching…"));EnableWindow(findBtn,FALSE);
    try{discoverWorker=thread(discoverNas);}
    catch(...){discovering=false;SetWindowTextW(findBtn,tr(L"Wyszukaj NAS…",L"Find NAS…"));EnableWindow(findBtn,TRUE);}
}
void pickDiscovered(const vector<NasFound>& found){
    HWND owner=IsWindowVisible(nasSettings)?nasSettings:win;
    if(found.empty()){
        notice(owner,tr(L"Nie znaleziono NAS-a w sieci lokalnej. Sprawdź, czy komputer i NAS są w tej samej sieci, albo wpisz adres ręcznie.",L"No NAS found on the local network. Make sure both devices are on the same network, or enter the address manually."),tr(L"Wyszukiwanie NAS",L"NAS search"));
        return;
    }
    size_t chosen=0;
    if(found.size()>1){
        HMENU menu=CreatePopupMenu();
        for(size_t i=0;i<found.size();++i){
            auto label=found[i].name+L" — "+(found[i].https?L"https://":L"http://")+found[i].host+L":"+to_wstring(found[i].port);
            AppendMenuW(menu,MF_STRING,(UINT_PTR)(i+1),label.c_str());
        }
        RECT r{};GetWindowRect(findBtn,&r);SetForegroundWindow(owner);
        int cmd=TrackPopupMenu(menu,TPM_RETURNCMD|TPM_LEFTALIGN|TPM_TOPALIGN,r.left,r.bottom,0,owner,nullptr);
        DestroyMenu(menu);PostMessageW(owner,WM_NULL,0,0);
        if(cmd<=0)return;
        chosen=(size_t)cmd-1;
    }
    auto& n=found[chosen];
    wstring address=wstring(n.https?L"https://":L"http://")+n.host+L":"+to_wstring(n.port);
    SetWindowTextW(url,address.c_str());updateNasSummary();save();monitorSuspended=false;
    log(wstring(tr(L"Wybrano NAS: ",L"NAS selected: "))+address);
}
void positionSettings(bool show){
    RECT r{};
    GetWindowRect(show?win:settings,&r);
    int x=r.left+(show?px(20):0),y=r.top+(show?px(30):0);
    RECT size{0,0,px(402),px(674)};
    AdjustWindowRectExForDpi(&size,WS_OVERLAPPED|WS_CAPTION|WS_SYSMENU,FALSE,WS_EX_TOOLWINDOW,dpi);
    int width=size.right-size.left,height=size.bottom-size.top;
    MONITORINFO mi{sizeof(mi)};
    if(GetMonitorInfoW(MonitorFromWindow(show?win:settings,MONITOR_DEFAULTTONEAREST),&mi)){
        x=(std::max)(int(mi.rcWork.left),(std::min)(x,int(mi.rcWork.right)-width));
        y=(std::max)(int(mi.rcWork.top),(std::min)(y,int(mi.rcWork.bottom)-height));
    }
    SetWindowPos(settings,show?HWND_TOP:nullptr,x,y,width,height,show?SWP_SHOWWINDOW:SWP_NOZORDER|SWP_NOACTIVATE);
}
LRESULT CALLBACK settingsProc(HWND h,UINT m,WPARAM wp,LPARAM lp){switch(m){case WM_DPICHANGED:{auto r=(RECT*)lp;SetWindowPos(h,nullptr,r->left,r->top,r->right-r->left,r->bottom-r->top,SWP_NOZORDER|SWP_NOACTIVATE);return 0;}case WM_CLOSE:save();ShowWindow(h,SW_HIDE);if(h==nasSettings){monitorSuspended=false;PostMessageW(win,WM_TIMER,79,0);}return 0;case WM_COMMAND:case WM_DRAWITEM:case WM_MEASUREITEM:case WM_CTLCOLORSTATIC:case WM_CTLCOLOREDIT:case WM_CTLCOLORLISTBOX:case WM_CTLCOLORBTN:case WM_ERASEBKGND:return proc(h,m,wp,lp);}return DefWindowProcW(h,m,wp,lp);}
LRESULT CALLBACK proc(HWND h,UINT m,WPARAM wp,LPARAM lp){if(h==win&&taskbarCreated&&m==taskbarCreated){trayReady=false;trayUpdate();return 0;}switch(m){case WM_CREATE:{win=h;dpi=GetDpiForWindow(h);brush=CreateSolidBrush(RGB(24,32,52));fieldBrush=CreateSolidBrush(RGB(25,45,62));auto label=[&](const wchar_t*s,int x,int y){ctl(L"STATIC",s,0,x,y,145,22);};auto edit=[&](int y,DWORD st=0){return ctl(L"EDIT",L"",WS_TABSTOP|ES_AUTOHSCROLL|st,160,y,420,24,0,WS_EX_CLIENTEDGE);};nasSettings=CreateWindowExW(WS_EX_TOOLWINDOW|WS_EX_CONTROLPARENT,L"SendToNASSettings",L"Ustawienia NAS",WS_OVERLAPPED|WS_CAPTION|WS_SYSMENU,0,0,px(610),px(280),win,nullptr,GetModuleHandle(nullptr),nullptr);if(!nasSettings)return -1;controlParent=nasSettings;label(L"Adres DSM:",12,16);url=edit(12);label(L"Użytkownik:",12,46);user=edit(42);label(L"Hasło:",12,76);pass=edit(72,ES_PASSWORD);label(L"Kod 2FA:",12,106);otp=edit(102);remember=ctl(L"BUTTON",L"Zapamiętaj hasło (DPAPI)",BS_AUTOCHECKBOX|WS_TABSTOP,160,132,300,24,306);insecure=ctl(L"BUTTON",L"Nie weryfikuj certyfikatu SSL",BS_AUTOCHECKBOX|WS_TABSTOP,12,160,350,24);fallback=ctl(L"BUTTON",L"Awaryjna konwersja torrent na magnet",BS_AUTOCHECKBOX|WS_TABSTOP,12,186,400,24);auto nasClose=ctl(L"BUTTON",L"Zamknij",WS_TABSTOP,420,218,160,28,13);captions.push_back({nasClose,L"Zamknij",L"Close"});for(auto &v:layout)if(v.h==url)v.w=280;findBtn=ctl(L"BUTTON",L"Wyszukaj NAS…",WS_TABSTOP,448,11,132,26,411);captions.push_back({findBtn,L"Wyszukaj NAS…",L"Find NAS…"});controlParent=nullptr;
// Persistent NAS header, page selector and footer.
nasSummary=ctl(L"STATIC",L"",SS_NOTIFY,12,5,516,55,14);
nasSummaryUser=ctl(L"STATIC",L"",SS_NOTIFY,12,27,516,22,15);ShowWindow(nasSummaryUser,SW_HIDE);
dmInfo=ctl(L"STATIC",L"",SS_NOTIFY,12,62,516,65,14);
ctl(L"STATIC",L"",0,12,128,516,1,17);
const wchar_t* pagePl[]={L"Wysyłanie",L"Download Station",L"Dziennik"};
const wchar_t* pageEn[]={L"Sending",L"Download Station",L"Log"};
for(int i=0;i<3;i++){
    pageButtons[i]=ctl(L"BUTTON",pagePl[i],WS_TABSTOP,12+174*i,134,170,30,520+i);
    captions.push_back({pageButtons[i],pagePl[i],pageEn[i]});
}
controlPage=pageSend;
linkLabel=ctl(L"STATIC",L"Linki (jeden w wierszu)",0,12,170,516,19);
links=ctl(L"EDIT",L"",ES_MULTILINE|ES_AUTOVSCROLL|WS_VSCROLL|WS_TABSTOP,12,192,354,48,0,WS_EX_CLIENTEDGE);SendMessageW(links,EM_LIMITTEXT,1048576,0);
ctl(L"BUTTON",L"Wklej ze schowka",WS_TABSTOP,374,192,154,23,4);
ctl(L"BUTTON",L"Dodaj linki",WS_TABSTOP,374,217,154,23,6);
queueLabel=ctl(L"STATIC",L"Kolejka linków i plików (0)",0,12,245,516,19);
queueList=ctl(WC_LISTVIEWW,L"",LVS_REPORT|LVS_NOCOLUMNHEADER|WS_TABSTOP,12,267,516,109,0,WS_EX_CLIENTEDGE);
setupList(queueList);
ctl(L"BUTTON",L"Dodaj pliki…",WS_TABSTOP,12,382,140,28,202);
ctl(L"BUTTON",L"Usuń zaznaczone",WS_TABSTOP,160,382,160,28,3);
controlPage=pageDownloads;
dmFilter=ctl(L"COMBOBOX",L"",CBS_DROPDOWNLIST|WS_TABSTOP,12,170,145,150,510);
dmInterval=ctl(L"COMBOBOX",L"",CBS_DROPDOWNLIST|WS_TABSTOP,165,170,85,150,511);
auto manualRefresh=ctl(L"BUTTON",L"Odśwież",WS_TABSTOP,388,170,140,25,523);captions.push_back({manualRefresh,L"Odśwież",L"Refresh"});
SetWindowSubclass(dmFilter,dmComboFace,92,0);SetWindowSubclass(dmInterval,dmComboFace,92,0);
for(auto v:{L"5 s",L"15 s",L"30 s",L"60 s"})SendMessageW(dmInterval,CB_ADDSTRING,0,(LPARAM)v);
SendMessage(dmInterval,CB_SETCURSEL,(std::min)(3u,(unsigned)GetPrivateProfileIntW(L"Settings",L"monitor_interval",1,config.c_str())),0);
monitorText=ctl(WC_LISTVIEWW,L"",LVS_REPORT|LVS_SHOWSELALWAYS|WS_TABSTOP,12,202,516,208,0,WS_EX_CLIENTEDGE);
ListView_SetExtendedListViewStyle(monitorText,LVS_EX_FULLROWSELECT|LVS_EX_DOUBLEBUFFER|LVS_EX_HEADERDRAGDROP|LVS_EX_INFOTIP|LVS_EX_CHECKBOXES);
for(int width:{280,100,85,85,85,115,115,70}){LVCOLUMNW col{};col.mask=LVCF_WIDTH;col.cx=px(width);ListView_InsertColumn(monitorText,Header_GetItemCount(ListView_GetHeader(monitorText)),&col);}
SetWindowSubclass(ListView_GetHeader(monitorText),dmHeaderPaint,91,0);dmLanguage();
controlPage=pageLog;
auto clearLog=ctl(L"BUTTON",L"Wyczyść dziennik",WS_TABSTOP,368,170,160,25,16);captions.push_back({clearLog,L"Wyczyść dziennik",L"Clear log"});
logbox=ctl(MSFTEDIT_CLASS,L"",ES_MULTILINE|ES_READONLY|ES_AUTOVSCROLL|WS_VSCROLL,12,202,516,208,0,WS_EX_CLIENTEDGE);
SendMessageW(logbox,EM_SETTARGETDEVICE,0,0);SendMessageW(logbox,EM_EXLIMITTEXT,0,0x7FFFFFF0);
controlPage=-1;
sendbtn=ctl(L"BUTTON",L"Wyślij do NAS",WS_TABSTOP|BS_DEFPUSHBUTTON,12,416,150,28,201);
progress=ctl(PROGRESS_CLASSW,L"",PBS_MARQUEE,172,421,356,18,0,WS_EX_CLIENTEDGE);
auto nasButton=ctl(L"BUTTON",L"Ustawienia NAS…",WS_TABSTOP,12,452,254,28,12);captions.push_back({nasButton,L"Ustawienia NAS…",L"NAS Settings…"});
auto settingsButton=ctl(L"BUTTON",L"Ustawienia…",WS_TABSTOP,274,452,254,28,9);captions.push_back({settingsButton,L"Ustawienia…",L"Settings…"});
setPage(pageSend);
settings=CreateWindowExW(WS_EX_TOOLWINDOW,L"SendToNASSettings",L"Ustawienia",WS_OVERLAPPED|WS_CAPTION|WS_SYSMENU,0,0,px(420),px(270),win,nullptr,GetModuleHandle(nullptr),nullptr);controlParent=settings;
topmost=ctl(L"BUTTON",L"Zawsze na wierzchu",BS_AUTOCHECKBOX|WS_TABSTOP,12,12,350,24,7);
ctl(L"STATIC",L"Język / Language:",0,12,48,150,22);language=ctl(L"COMBOBOX",L"",CBS_DROPDOWNLIST|CBS_OWNERDRAWFIXED|CBS_HASSTRINGS|WS_TABSTOP,170,44,220,120,8);SendMessageW(language,CB_ADDSTRING,0,(LPARAM)L"Polski");SendMessageW(language,CB_ADDSTRING,0,(LPARAM)L"English");
ctl(L"STATIC",L"Motyw:",0,12,84,150,22);themeCombo=ctl(L"COMBOBOX",L"",CBS_DROPDOWNLIST|CBS_OWNERDRAWFIXED|CBS_HASSTRINGS|WS_TABSTOP,170,80,220,240,5);for(auto &p:palettes)SendMessageW(themeCombo,CB_ADDSTRING,0,(LPARAM)p.name);
auto sl=ctl(L"STATIC",L"Skalowanie:",0,12,120,150,22);captions.push_back({sl,L"Skalowanie:",L"Scale:"});scaleCombo=ctl(L"COMBOBOX",L"",CBS_DROPDOWNLIST|CBS_OWNERDRAWFIXED|CBS_HASSTRINGS|WS_TABSTOP,170,116,220,300,10);for(auto t:{L"Auto",L"70%",L"75%",L"80%",L"90%",L"100%",L"125%",L"150%",L"175%",L"200%"})SendMessageW(scaleCombo,CB_ADDSTRING,0,(LPARAM)t);auto ch=ctl(L"STATIC",L"Monitorowanie schowka",0,12,155,378,22);captions.push_back({ch,L"Monitorowanie schowka",L"Clipboard monitoring"});clipEnable=ctl(L"BUTTON",L"Automatycznie przechwytuj linki",BS_AUTOCHECKBOX|WS_TABSTOP,12,180,378,24,301);captions.push_back({clipEnable,L"Automatycznie przechwytuj linki",L"Automatically capture links"});clipMode=ctl(L"COMBOBOX",L"",CBS_DROPDOWNLIST|CBS_OWNERDRAWFIXED|CBS_HASSTRINGS|WS_TABSTOP,12,210,378,120,302);clipLanguage();clipSound=ctl(L"BUTTON",L"Powiadomienie dźwiękowe",BS_AUTOCHECKBOX|WS_TABSTOP,12,244,378,24,303);captions.push_back({clipSound,L"Powiadomienie dźwiękowe",L"Sound notification"});clipLog=ctl(L"BUTTON",L"Informuj w dzienniku",BS_AUTOCHECKBOX|WS_TABSTOP,12,272,378,24,304);captions.push_back({clipLog,L"Informuj w dzienniku",L"Log captured links"});auto th=ctl(L"STATIC",L"Zasobnik systemowy",0,12,304,378,22);captions.push_back({th,L"Zasobnik systemowy",L"System tray"});const wchar_t* pl[]={L"Minimalizuj do zasobnika",L"Zamykaj do zasobnika",L"Uruchamiaj zminimalizowany",L"Uruchamiaj wraz z Windows",L"Powiadomienia o przechwyceniu linków",L"Powiadomienia o zakończeniu wysyłania"};const wchar_t* en[]={L"Minimize to tray",L"Close to tray",L"Start minimized",L"Start with Windows",L"Notify when links are captured",L"Notify when sending finishes"};for(int i=0;i<6;i++){trayOpts[i]=ctl(L"BUTTON",pl[i],BS_AUTOCHECKBOX|WS_TABSTOP,12,328+i*28,378,24,401+i);captions.push_back({trayOpts[i],pl[i],en[i]});}logApiCheck=ctl(L"BUTTON",L"Pokazuj wersję API w dzienniku",BS_AUTOCHECKBOX|WS_TABSTOP,12,500,378,24,407);captions.push_back({logApiCheck,L"Pokazuj wersję API w dzienniku",L"Show API version in journal"});snapCheck=ctl(L"BUTTON",L"Przyciągaj okno do krawędzi (Shift: pomiń)",BS_AUTOCHECKBOX|WS_TABSTOP,12,528,378,24,408);captions.push_back({snapCheck,L"Przyciągaj okno do krawędzi (Shift: pomiń)",L"Snap window to edges (Shift: bypass)"});
auto unitLabel=ctl(L"STATIC",L"Pojemność NAS:",0,12,564,150,22);captions.push_back({unitLabel,L"Pojemność NAS:",L"NAS capacity:"});
capacityCombo=ctl(L"COMBOBOX",L"",CBS_DROPDOWNLIST|CBS_OWNERDRAWFIXED|CBS_HASSTRINGS|WS_TABSTOP,170,560,220,180,409);capacityLanguage();
auto digitsLabel=ctl(L"STATIC",L"Miejsca po przecinku:",0,12,600,154,22);captions.push_back({digitsLabel,L"Miejsca po przecinku:",L"Decimal places:"});
capacityDigitsCombo=ctl(L"COMBOBOX",L"",CBS_DROPDOWNLIST|CBS_OWNERDRAWFIXED|CBS_HASSTRINGS|WS_TABSTOP,170,596,220,100,410);for(auto t:{L"0",L"1",L"2"})SendMessageW(capacityDigitsCombo,CB_ADDSTRING,0,(LPARAM)t);SendMessage(capacityDigitsCombo,CB_SETCURSEL,capacityDigits,0);
auto close=ctl(L"BUTTON",L"Zamknij",WS_TABSTOP,250,634,140,28,11);captions.push_back({close,L"Zamknij",L"Close"});controlParent=nullptr;

SetTimer(h,77,500,nullptr);{int intervals[]={5000,15000,30000,60000};SetTimer(h,79,intervals[(int)SendMessage(dmInterval,CB_GETCURSEL,0,0)],nullptr);}resizeUI();load();dmLoadColumns();clipLanguage();{int mode=GetPrivateProfileIntW(L"Settings",L"clipboard_mode",0,config.c_str());SendMessage(clipMode,CB_SETCURSEL,mode>=0&&mode<3?mode:0,0);}resizeUI();setPage(activePage);applyLanguage();restoreQueue();loadHistory();refreshClip();applyTopmost();theme();DragAcceptFiles(h,TRUE);int n;auto argv=CommandLineToArgvW(GetCommandLineW(),&n);if(argv){for(int i=1;i<n;i++){if(wstring(argv[i])==L"--tray-start")continue;if(islink(argv[i]))addlink(argv[i]);else addfile(argv[i]);}LocalFree(argv);}return 0;}case TRAYRESTORE:trayShow();return 0;case TRAYMSG:if(lp==WM_LBUTTONDBLCLK){trayShow();return 0;}if(lp==WM_RBUTTONUP||lp==WM_CONTEXTMENU){HMENU menu=CreatePopupMenu();AppendMenuW(menu,MF_STRING,1,tr(L"Pokaż SendToNAS",L"Show SendToNAS"));AppendMenuW(menu,MF_STRING|(clipListening?MF_CHECKED:MF_UNCHECKED),2,tr(L"Monitorowanie schowka",L"Clipboard monitoring"));AppendMenuW(menu,MF_STRING|(busy?MF_GRAYED:0),3,tr(L"Wyślij do NAS",L"Send to NAS"));AppendMenuW(menu,MF_SEPARATOR,0,nullptr);AppendMenuW(menu,MF_STRING,4,tr(L"Ustawienia NAS",L"NAS Settings"));AppendMenuW(menu,MF_STRING,5,tr(L"Ustawienia",L"Settings"));AppendMenuW(menu,MF_SEPARATOR,0,nullptr);AppendMenuW(menu,MF_STRING,6,tr(L"Zakończ program",L"Exit"));POINT pt{};GetCursorPos(&pt);SetForegroundWindow(h);int cmd=TrackPopupMenu(menu,TPM_RETURNCMD|TPM_RIGHTBUTTON,pt.x,pt.y,0,h,nullptr);DestroyMenu(menu);PostMessageW(h,WM_NULL,0,0);switch(cmd){case 1:trayShow();break;case 2:setChecked(clipEnable,!clipListening);refreshClip();save();trayUpdate();break;case 3:trayShow();start();break;case 4:case 5:trayShow();SendMessageW(h,WM_COMMAND,cmd==4?12:9,0);break;case 6:trayExit=true;SendMessageW(h,WM_CLOSE,0,0);break;}return 0;}return 0;case WM_CLIPBOARDUPDATE:captureClipboard();return 0;case WM_TIMER:if(wp==80){KillTimer(h,80);save();flushHistory();ExitProcess(0);}if(wp==78){KillTimer(h,78);captureClipboard();return 0;}if(wp==79){refreshMonitor();return 0;}if(wp==77){trayUpdate();if(!IsWindowVisible(h)||IsIconic(h))return 0;for(HWND e:{links,logbox})if(e&&IsWindowVisible(e)){RECT er{};GetClientRect(e,&er);HDC dc=GetDC(e);auto old=SelectObject(dc,font);TEXTMETRICW tm{};GetTextMetricsW(dc,&tm);SelectObject(dc,old);ReleaseDC(e,dc);int lines=(int)SendMessage(e,EM_GETLINECOUNT,0,0);bool needed=lines*(tm.tmHeight+tm.tmExternalLeading)>er.bottom-(e==logbox?2*px(5):4);bool shown=(GetWindowLongPtrW(e,GWL_STYLE)&WS_VSCROLL)!=0;if(needed!=shown)ShowScrollBar(e,SB_VERT,needed);}return 0;}break;case WM_MOVING:if(snapEnabled&&!(GetKeyState(VK_SHIFT)&0x8000)&&!IsZoomed(h)&&lp){snapWindow(h,*reinterpret_cast<RECT*>(lp));return TRUE;}break;case WM_SHOWWINDOW:if(wp&&monitorText)PostMessageW(h,WM_TIMER,79,0);break;case WM_SIZE:if(wp==SIZE_MINIMIZED){if(tick(trayOpts[0])&&trayReady)trayHide();return 0;}if(logbox){resizeUI();InvalidateRect(h,nullptr,TRUE);}return 0;case WM_DPICHANGED:{dpi=HIWORD(wp);auto r=(RECT*)lp;SetWindowPos(h,nullptr,r->left,r->top,r->right-r->left,r->bottom-r->top,SWP_NOZORDER|SWP_NOACTIVATE);resizeUI();return 0;}case WM_GETMINMAXINFO:{auto p=(MINMAXINFO*)lp;RECT r{0,0,px(mainWidth),px(mainHeight)};AdjustWindowRectExForDpi(&r,WS_OVERLAPPEDWINDOW,FALSE,0,dpi);p->ptMinTrackSize={r.right-r.left,r.bottom-r.top};return 0;}case WM_MEASUREITEM:{auto mi=(MEASUREITEMSTRUCT*)lp;if(mi->CtlType==ODT_COMBOBOX){mi->itemHeight=px(23);return TRUE;}break;}case WM_DRAWITEM:{auto d=(DRAWITEMSTRUCT*)lp;if(d->CtlType==ODT_COMBOBOX){auto &p=pal();auto r=d->rcItem;bool selected=(d->itemState&ODS_SELECTED)!=0;fill(d->hDC,r,selected?p.button:p.field);SetBkMode(d->hDC,TRANSPARENT);SetTextColor(d->hDC,p.value);if(d->itemID!=(UINT)-1){auto n=SendMessageW(d->hwndItem,CB_GETLBTEXTLEN,d->itemID,0);if(n>=0){wstring t((size_t)n+1,0);SendMessageW(d->hwndItem,CB_GETLBTEXT,d->itemID,(LPARAM)t.data());r.left+=px(5);DrawTextW(d->hDC,t.c_str(),-1,&r,DT_SINGLELINE|DT_VCENTER|DT_NOPREFIX);}}return TRUE;}if(d->CtlType!=ODT_BUTTON)break;auto &p=pal();int buttonId=GetDlgCtrlID(d->hwndItem);bool primary=d->hwndItem==sendbtn||(buttonId>=520&&buttonId<=522&&buttonId-520==activePage);COLORREF bg=primary?p.accent:p.button;if(d->itemState&ODS_SELECTED)bg=blend(bg,p.fg,1,5);childBackground(d->hwndItem,d->hDC,d->rcItem);rounded(d->hDC,d->rcItem,bg,borderColor());COLORREF color=(d->itemState&ODS_DISABLED)?(themeIndex==6?RGB(100,100,100):blend(p.fg,bg,1,2)):(primary?RGB(255,255,255):p.fg);int id=GetDlgCtrlID(d->hwndItem);int iconId=0;switch(id){case 201:iconId=1;break;case 202:iconId=2;break;case 3:case 4:case 6:case 9:case 11:case 12:case 13:case 16:iconId=id;break;}drawButtonContent(d->hwndItem,d->hDC,d->rcItem,iconId,color);return TRUE;}case WM_COMMAND:if(LOWORD(wp)==510&&HIWORD(wp)==CBN_SELCHANGE){dmRender();return 0;}if(LOWORD(wp)==511&&HIWORD(wp)==CBN_SELCHANGE){int i=(int)SendMessage(dmInterval,CB_GETCURSEL,0,0);if(i>=0&&i<4){int intervals[]={5000,15000,30000,60000};SetTimer(win,79,intervals[i],nullptr);WritePrivateProfileStringW(L"Settings",L"monitor_interval",to_wstring(i).c_str(),config.c_str());}return 0;}if((HWND)lp==pass&&HIWORD(wp)==EN_CHANGE&&!loadingConfig){passwordDirty=true;return 0;}switch(LOWORD(wp)){case 411:if(lp&&HIWORD(wp)==BN_CLICKED)startDiscovery();break;case 520:case 521:case 522:
    if(h==win&&HIWORD(wp)==BN_CLICKED){
        setPage(LOWORD(wp)-520,true);
        error_code ec;if(fs::exists(config,ec))WritePrivateProfileStringW(L"Settings",L"active_page",to_wstring(activePage).c_str(),config.c_str());
    }break;
case 523:if(h==win&&HIWORD(wp)==BN_CLICKED)refreshMonitor({},{},true);break;
case 408:if(HIWORD(wp)==BN_CLICKED){snapEnabled=tick(snapCheck);save();}break;case 409:case 410:if(HIWORD(wp)==CBN_SELCHANGE){int unit=(int)SendMessage(capacityCombo,CB_GETCURSEL,0,0),digits=(int)SendMessage(capacityDigitsCombo,CB_GETCURSEL,0,0);if(unit>=0&&unit<6&&digits>=0&&digits<=2){capacityUnit=unit;capacityDigits=digits;rebuildHeaderStorage();save();}}break;case 407:logApi=tick(logApiCheck);save();break;case 401:case 402:case 403:case 405:case 406:save();break;case 404:trayAutostart();save();break;case 306:if(lp && HIWORD(wp)==BN_CLICKED){passwordDirty=true;save();}break;case 301:refreshClip();save();break;case 302:if(HIWORD(wp)==CBN_SELCHANGE){clipPending.clear();save();}break;case 303:case 304:save();break;case IDCANCEL:if(h==settings||h==nasSettings)SendMessageW(h,WM_CLOSE,0,0);return 0;case IDOK:return 0;case 16:journal.clear();SetWindowTextW(logbox,L"");break;case 14:case 15:case 12:{RECT r;GetWindowRect(win,&r);RECT size{0,0,px(594),px(258)};AdjustWindowRectExForDpi(&size,WS_OVERLAPPED|WS_CAPTION|WS_SYSMENU,FALSE,WS_EX_TOOLWINDOW,dpi);SetWindowPos(nasSettings,HWND_TOP,r.left+px(20),r.top+px(30),size.right-size.left,size.bottom-size.top,SWP_SHOWWINDOW);break;}case 13:save();ShowWindow(nasSettings,SW_HIDE);monitorSuspended=false;PostMessageW(h,WM_TIMER,79,0);break;case 9:positionSettings(true);break;case 11:save();ShowWindow(settings,SW_HIDE);break;case 10:if(HIWORD(wp)==CBN_SELCHANGE){int i=(int)SendMessage(scaleCombo,CB_GETCURSEL,0,0);dmSaveColumns();scalePercent=i>=0&&i<(int)(sizeof(scaleValues)/sizeof(scaleValues[0]))?scaleValues[i]:0;RECT r{0,0,px(mainWidth),px(mainHeight)};AdjustWindowRectExForDpi(&r,WS_OVERLAPPEDWINDOW,FALSE,0,dpi);SetWindowPos(win,nullptr,0,0,r.right-r.left,r.bottom-r.top,SWP_NOMOVE|SWP_NOZORDER);positionSettings(false);if(IsWindowVisible(nasSettings)){RECT nr{0,0,px(594),px(258)};AdjustWindowRectExForDpi(&nr,WS_OVERLAPPED|WS_CAPTION|WS_SYSMENU,FALSE,WS_EX_TOOLWINDOW,dpi);SetWindowPos(nasSettings,nullptr,0,0,nr.right-nr.left,nr.bottom-nr.top,SWP_NOMOVE|SWP_NOZORDER);}resizeUI();save();}break;case 201:if(lp && HIWORD(wp)==BN_CLICKED)start();break;case 202:if(lp && HIWORD(wp)==BN_CLICKED)pick();break;case 3:removeChecked();break;case 6:importLinks();break;case 4:if(OpenClipboard(h)){auto p=GetClipboardData(CF_UNICODETEXT);if(p){auto s=(wchar_t*)GlobalLock(p);if(s){for(auto& l:parseLinks(s))addlink(l);GlobalUnlock(p);}}CloseClipboard();}break;case 5:if(HIWORD(wp)==CBN_SELCHANGE){auto i=SendMessage(themeCombo,CB_GETCURSEL,0,0);if(i>=0&&i<8){themeIndex=(int)i;resizeUI();theme();save();}}break;case 7:if(HIWORD(wp)==BN_CLICKED){applyTopmost();save();}break;case 8:if(HIWORD(wp)==CBN_SELCHANGE){english.store(SendMessage(language,CB_GETCURSEL,0,0)==1);applyLanguage();clipLanguage();save();}break;}return 0;case WM_CONTEXTMENU:{HWND list=(HWND)wp;if(monitorText&&list==monitorText){dmMenu();return 0;}if(list==logbox){HMENU menu=CreatePopupMenu();AppendMenuW(menu,MF_STRING,1,tr(L"Kopiuj",L"Copy"));AppendMenuW(menu,MF_STRING,2,tr(L"Zaznacz wszystko",L"Select all"));POINT pt{GET_X_LPARAM(lp),GET_Y_LPARAM(lp)};if(pt.x==-1&&pt.y==-1){GetCursorPos(&pt);}int cmd=TrackPopupMenu(menu,TPM_RETURNCMD|TPM_RIGHTBUTTON,pt.x,pt.y,0,h,nullptr);DestroyMenu(menu);if(cmd==1)SendMessageW(logbox,WM_COPY,0,0);if(cmd==2)SendMessageW(logbox,EM_SETSEL,0,-1);return 0;}if(list!=queueList)break;HMENU menu=CreatePopupMenu();AppendMenuW(menu,MF_STRING,1,tr(L"Kopiuj zaznaczone",L"Copy checked"));AppendMenuW(menu,MF_STRING,2,tr(L"Zaznacz wszystko",L"Check all"));AppendMenuW(menu,MF_STRING,3,tr(L"Odznacz wszystko",L"Uncheck all"));AppendMenuW(menu,MF_STRING,4,tr(L"Usuń zaznaczone",L"Remove checked"));POINT pt;GetCursorPos(&pt);int cmd=TrackPopupMenu(menu,TPM_RETURNCMD|TPM_RIGHTBUTTON,pt.x,pt.y,0,h,nullptr);DestroyMenu(menu);wstring copied;
if(cmd==1){for(int i=0;i<ListView_GetItemCount(list);++i)if(ListView_GetCheckState(list,i))copied+=queueValue(i)+L"\r\n";}
else if(cmd==2||cmd==3){for(int i=0;i<ListView_GetItemCount(list);++i)ListView_SetCheckState(list,i,cmd==2);}
else if(cmd==4&&!busy){for(int i=ListView_GetItemCount(list)-1;i>=0;--i)if(ListView_GetCheckState(list,i))eraseQueueRow(i);persistQueue();}
if(!copied.empty()&&OpenClipboard(h)){auto mem=GlobalAlloc(GMEM_MOVEABLE,(copied.size()+1)*sizeof(wchar_t));if(mem){auto ptr=GlobalLock(mem);if(ptr){memcpy(ptr,copied.c_str(),(copied.size()+1)*sizeof(wchar_t));GlobalUnlock(mem);EmptyClipboard();if(!SetClipboardData(CF_UNICODETEXT,mem))GlobalFree(mem);}else GlobalFree(mem);}CloseClipboard();clipSequence=GetClipboardSequenceNumber();}return 0;}case WM_NOTIFY:{auto hdr=(NMHDR*)lp;if(monitorText&&hdr&&hdr->hwndFrom==ListView_GetHeader(monitorText)&&dmColumnsReady&&!dmApplying){if(hdr->code==HDN_ENDTRACKW||hdr->code==HDN_ENDTRACKA){auto n=(NMHEADERW*)lp;if(n->iItem>=0&&n->iItem<8&&n->pitem&&(n->pitem->mask&HDI_WIDTH)){dmWidths[n->iItem]=(std::max)(24,MulDiv(n->pitem->cxy,100,dmScale()));dmSaveColumns();}}}if(monitorText&&hdr&&hdr->hwndFrom==monitorText){if(hdr->code==LVN_ITEMCHANGED&&!dmRendering){auto n=(NMLISTVIEW*)lp;if((n->uChanged&LVIF_STATE)&&((n->uOldState^n->uNewState)&LVIS_STATEIMAGEMASK))dmCaptureChecks();}if(hdr->code==LVN_GETINFOTIPW){auto tip=(NMLVGETINFOTIPW*)lp;LVITEMW item{};item.mask=LVIF_PARAM;item.iItem=tip->iItem;if(tip->pszText&&tip->cchTextMax>0&&ListView_GetItem(monitorText,&item)&&item.lParam>=0&&size_t(item.lParam)<dmTasks.size())lstrcpynW(tip->pszText,dmTasks[item.lParam].title.c_str(),tip->cchTextMax);return 0;}if(hdr->code==LVN_COLUMNCLICK){int c=((NMLISTVIEW*)lp)->iSubItem;dmAscending=dmSort==c?!dmAscending:true;dmSort=c;dmRender();InvalidateRect(ListView_GetHeader(monitorText),nullptr,FALSE);return 0;}if(hdr->code==NM_CUSTOMDRAW){auto cd=(NMLVCUSTOMDRAW*)lp;auto stage=cd->nmcd.dwDrawStage;if(stage==CDDS_PREPAINT)return CDRF_NOTIFYITEMDRAW;if(stage==CDDS_ITEMPREPAINT)return CDRF_NOTIFYSUBITEMDRAW;if(stage==(CDDS_ITEMPREPAINT|CDDS_SUBITEM)){auto k=cd->nmcd.lItemlParam;if(k>=0&&size_t(k)<dmTasks.size()){auto& t=dmTasks[k];bool selected=(ListView_GetItemState(monitorText,(int)cd->nmcd.dwItemSpec,LVIS_SELECTED)&LVIS_SELECTED)!=0;cd->clrText=selected?GetSysColor(COLOR_HIGHLIGHTTEXT):pal().value;cd->clrTextBk=selected?GetSysColor(COLOR_HIGHLIGHT):pal().field;if(cd->iSubItem==1&&!selected){if(t.status=="error")cd->clrText=themeIndex==6?RGB(160,20,30):RGB(255,135,140);if(t.status=="paused")cd->clrText=themeIndex==6?RGB(130,85,0):RGB(245,190,100);if(t.status=="downloading")cd->clrText=themeIndex==6?RGB(20,80,150):RGB(130,190,255);if(t.status=="finished")cd->clrText=themeIndex==6?RGB(20,105,45):RGB(120,215,155);}if(cd->iSubItem==2){RECT r{};ListView_GetSubItemRect(monitorText,(int)cd->nmcd.dwItemSpec,2,LVIR_BOUNDS,&r);fill(cd->nmcd.hdc,r,cd->clrTextBk);InflateRect(&r,-3,-3);fill(cd->nmcd.hdc,r,blend(pal().field,pal().value,2,10));RECT bar=r;bar.right=bar.left+(LONG)((bar.right-bar.left)*dmPercent(t)/100);fill(cd->nmcd.hdc,bar,pal().accent);auto v=dmCell(t,2);SetBkMode(cd->nmcd.hdc,TRANSPARENT);SetTextColor(cd->nmcd.hdc,themeIndex==6?RGB(0,0,0):RGB(255,255,255));DrawTextW(cd->nmcd.hdc,v.c_str(),-1,&r,DT_CENTER|DT_VCENTER|DT_SINGLELINE);return CDRF_SKIPDEFAULT;}}return CDRF_NEWFONT;}}}if(hdr&&hdr->hwndFrom==queueList&&hdr->code==NM_CUSTOMDRAW){auto cd=(NMLVCUSTOMDRAW*)lp;if(cd->nmcd.dwDrawStage==CDDS_PREPAINT)return CDRF_NOTIFYITEMDRAW;if(cd->nmcd.dwDrawStage==CDDS_ITEMPREPAINT){cd->clrText=pal().value;cd->clrTextBk=((int)cd->nmcd.dwItemSpec==(int)(INT_PTR)GetPropW(hdr->hwndFrom,L"NASrow")-1)?blend(pal().field,pal().value,1,10):pal().field;return CDRF_NEWFONT;}}if(hdr&&hdr->hwndFrom==queueList){
    if(hdr->code==LVN_INSERTITEM||hdr->code==LVN_DELETEITEM)updateQueueTitle();
    else if(hdr->code==LVN_GETINFOTIPW){auto tip=(NMLVGETINFOTIPW*)lp;auto value=queueValue(tip->iItem);if(tip->pszText&&tip->cchTextMax>0)lstrcpynW(tip->pszText,value.c_str(),tip->cchTextMax);return 0;}
}break;}case WM_DROPFILES:{auto d=(HDROP)wp;UINT n=DragQueryFileW(d,0xffffffff,nullptr,0);for(UINT i=0;i<n;i++){wstring s(DragQueryFileW(d,i,nullptr,0)+1,0);DragQueryFileW(d,i,s.data(),(UINT)s.size());s.resize(wcslen(s.c_str()));addfile(s);}DragFinish(d);return 0;}case MONITOR_DONE:{auto p=(DMResult*)lp;if(monitorWorker.joinable())monitorWorker.join();monitorBusy=false;if(p->error.empty()){wstring signature;for(auto& t:p->tasks){signature+=w(t.id)+L"|";for(int i=0;i<8;i++)signature+=dmCell(t,i)+L"|";signature+=t.destination+L"\n";}if(signature!=dmSignature){dmSignature=signature;dmCaptureChecks();auto keepSel=dmSelectedIds();dmTasks=move(p->tasks);set<string> live;for(auto& t:dmTasks)if(dmChecked.count(t.id))live.insert(t.id);dmChecked.swap(live);dmRender(&keepSel);}headerModel.clear();headerSystem.clear();headerCapacity=move(p->capacities);auto info=p->info;auto dsm=info.find(L"DSM:");if(dsm!=wstring::npos){if(dsm>3)headerModel=info.substr(0,dsm-3);headerSystem=info.substr(dsm);if(headerSystem.rfind(L"DSM: DSM ",0)==0)headerSystem.erase(5,4);}rebuildHeaderStorage();SetWindowTextW(dmInfo,p->info.c_str());InvalidateRect(nasSummary,nullptr,FALSE);InvalidateRect(dmInfo,nullptr,FALSE);}else{headerSystem.clear();headerStorage.clear();headerCapacity.clear();headerFreeRatio.clear();monitorSuspended=true;SetWindowTextW(dmInfo,(p->error+tr(L" — odświeżanie wstrzymane (menu: Odśwież)",L" — auto-refresh paused (menu: Refresh)")).c_str());InvalidateRect(dmInfo,nullptr,FALSE);dmSignature.clear();ListView_DeleteAllItems(monitorText);dmTasks.clear();}delete p;if(trayExit&&!busy)PostMessageW(h,WM_CLOSE,0,0);return 0;}case DISCOVER_DONE:{auto found=(vector<NasFound>*)lp;if(discoverWorker.joinable())discoverWorker.join();discovering=false;if(trayExit||shutdownRequested.load()){delete found;if(!busy&&!monitorBusy)PostMessageW(h,WM_CLOSE,0,0);return 0;}SetWindowTextW(findBtn,tr(L"Wyszukaj NAS…",L"Find NAS…"));EnableWindow(findBtn,TRUE);pickDiscovered(*found);delete found;return 0;}case LOG:{auto p=(wstring*)lp;log(*p);if(p->rfind(L"[OK]",0)==0||p->rfind(L"[BŁĄD]",0)==0||p->rfind(L"[ERROR]",0)==0)recordHistory(journal.back().text);delete p;return 0;}case DONE:{auto r=(Result*)lp;for(int i=(int)paths.size()-1;i>=0;--i)if(r->files.count(paths[i]))eraseQueueRow(static_cast<int>(linkitems.size())+i);
for(int i=(int)linkitems.size()-1;i>=0;--i)if(r->links.count(linkitems[i]))eraseQueueRow(i);persistQueue();flushHistory();size_t sent=r->links.size()+r->files.size(), total=r->total;delete r;if(worker.joinable())worker.join();busy=false;SetWindowTextW(otp,L"");monitorSuspended=false;trayError=!cancelRequested&&sent<total;if(!trayExit)trayUpdate();if(!trayExit&&tick(trayOpts[5]))trayNotify(tr(L"Wysyłanie do NAS",L"Sending to NAS"),wstring(cancelRequested?tr(L"Anulowano. Wysłano: ",L"Cancelled. Sent: "):tr(L"Wysłano: ",L"Sent: "))+to_wstring(sent)+L" / "+to_wstring(total));if(trayExit){PostMessageW(h,WM_CLOSE,0,0);return 0;}SetWindowTextW(sendbtn,tr(L"Wyślij do NAS",L"Send to NAS"));SendMessage(progress,PBM_SETMARQUEE,FALSE,0);if(cancelRequested)clipPending.clear();else sendCaptured();return 0;}case WM_CTLCOLORSTATIC:case WM_CTLCOLOREDIT:case WM_CTLCOLORLISTBOX:case WM_CTLCOLORBTN:{auto &p=pal();HWND c=(HWND)lp;bool field=c==monitorText||c==logbox||c==links||c==queueList||c==url||c==user||c==pass||c==otp||c==themeCombo||c==language||c==scaleCombo||c==clipMode||c==capacityCombo||c==capacityDigitsCombo||m==WM_CTLCOLORLISTBOX;SetTextColor((HDC)wp,field?p.value:p.fg);SetBkColor((HDC)wp,field?p.field:p.bg);if(!field)SetBkMode((HDC)wp,TRANSPARENT);return (LRESULT)(field?fieldBrush:GetStockObject(NULL_BRUSH));}case WM_ERASEBKGND:{RECT r;GetClientRect(h,&r);auto &p=pal();if(p.bg==p.bottom)FillRect((HDC)wp,&r,brush);else{int height=(std::max)(1L,r.bottom);for(int y=0;y<height;y+=4){RECT band{0,y,r.right,(std::min)(y+4,height)};auto b=CreateSolidBrush(blend(p.bg,p.bottom,y,height));FillRect((HDC)wp,&band,b);DeleteObject(b);}}return 1;}case WM_CLOSE:if(!trayExit&&tick(trayOpts[1])&&trayReady){trayHide();save();return 0;}if(!shutdownRequested.exchange(true)){trayExit=true;cancelRequested=true;KillTimer(h,77);KillTimer(h,78);KillTimer(h,79);ShowWindow(settings,SW_HIDE);ShowWindow(nasSettings,SW_HIDE);ShowWindow(h,SW_HIDE);trayRemove();SetTimer(h,80,2500,nullptr);}if(busy||monitorBusy||discovering)return 0;save();flushHistory();DestroyWindow(h);return 0;case WM_DESTROY:trayRemove();KillTimer(h,77);KillTimer(h,79);if(clipListening)RemoveClipboardFormatListener(h);KillTimer(h,78);if(IsWindow(queueList)){auto im=ListView_SetImageList(queueList,nullptr,LVSIL_STATE);if(im)ImageList_Destroy(im);}DeleteObject(brush);DeleteObject(fieldBrush);DeleteObject(font);PostQuitMessage(0);return 0;}return DefWindowProcW(h,m,wp,lp);}
int WINAPI wWinMain(HINSTANCE inst,HINSTANCE,LPWSTR,int show){HANDLE mutex=CreateMutexW(nullptr,FALSE,L"Local\\SendToNAS.Tray.SingleInstance");if(!mutex)return 1;bool duplicate=GetLastError()==ERROR_ALREADY_EXISTS;struct MutexGuard{HANDLE h;~MutexGuard(){CloseHandle(h);}} mg{mutex};if(duplicate){for(int i=0;i<40;i++){HWND existing=FindWindowW(L"SendToNASWindow",nullptr);if(existing){PostMessageW(existing,TRAYRESTORE,0,0);break;}Sleep(50);}return 0;}taskbarCreated=RegisterWindowMessageW(L"TaskbarCreated");HMODULE rich=LoadLibraryW(L"Msftedit.dll");if(!rich)return 1;struct RichGuard{HMODULE h;~RichGuard(){FreeLibrary(h);}} richGuard{rich};Gdiplus::GdiplusStartupInput gi; ULONG_PTR token=0; if(Gdiplus::GdiplusStartup(&token,&gi,nullptr)!=Gdiplus::Ok)return 1; struct GdiGuard{ULONG_PTR t;~GdiGuard(){Gdiplus::GdiplusShutdown(t);}} guard{token};SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);dpi=GetDpiForSystem();wchar_t p[32768];GetModuleFileNameW(nullptr,p,32768);config=fs::path(p).parent_path()/L"SendToNAS.ini";INITCOMMONCONTROLSEX ic{sizeof(ic),ICC_PROGRESS_CLASS|ICC_LISTVIEW_CLASSES};InitCommonControlsEx(&ic);WNDCLASSW c{};c.lpfnWndProc=proc;c.hInstance=inst;c.lpszClassName=L"SendToNASWindow";c.hCursor=LoadCursor(nullptr,IDC_ARROW);c.hIcon=LoadIconW(inst,MAKEINTRESOURCEW(101));c.hbrBackground=(HBRUSH)(COLOR_WINDOW+1);RegisterClassW(&c);c.lpfnWndProc=settingsProc;c.lpszClassName=L"SendToNASSettings";RegisterClassW(&c);c.lpszClassName=L"SendToNASWindow";RECT r{0,0,px(mainWidth),px(mainHeight)};DWORD st=WS_OVERLAPPEDWINDOW;AdjustWindowRectExForDpi(&r,st,FALSE,0,dpi);auto h=CreateWindowW(c.lpszClassName,L"Wyślij do Download Station",st,CW_USEDEFAULT,CW_USEDEFAULT,r.right-r.left,r.bottom-r.top,nullptr,nullptr,inst,nullptr);if(!h)return 1;wchar_t geometry[128]{};
GetPrivateProfileStringW(L"Settings",L"window",L"",geometry,128,config.c_str());
RECT saved{},actual{};GetWindowRect(h,&actual);
RECT wanted{0,0,px(mainWidth),px(mainHeight)};
AdjustWindowRectExForDpi(&wanted,st,FALSE,0,dpi);
int width=wanted.right-wanted.left,height=wanted.bottom-wanted.top,x=actual.left,y=actual.top;
if(swscanf_s(geometry,L"%ld %ld %ld %ld",&saved.left,&saved.top,&saved.right,&saved.bottom)==4&&saved.right>saved.left&&saved.bottom>saved.top&&MonitorFromRect(&saved,MONITOR_DEFAULTTONULL)){
    x=saved.left;y=saved.top;
    if(GetPrivateProfileIntW(L"Settings",L"layout_version",0,config.c_str())==8){
        width=(std::max)(width,int(saved.right-saved.left));height=(std::max)(height,int(saved.bottom-saved.top));
    }
}
POINT anchor{x,y};MONITORINFO mi{sizeof(mi)};
if(GetMonitorInfoW(MonitorFromPoint(anchor,MONITOR_DEFAULTTONEAREST),&mi)){
    width=(std::max)(int(wanted.right-wanted.left),(std::min)(width,int(mi.rcWork.right-mi.rcWork.left)));
    height=(std::max)(int(wanted.bottom-wanted.top),(std::min)(height,int(mi.rcWork.bottom-mi.rcWork.top)));
    x=(std::max)(int(mi.rcWork.left),(std::min)(x,int(mi.rcWork.right)-width));
    y=(std::max)(int(mi.rcWork.top),(std::min)(y,int(mi.rcWork.bottom)-height));
}
SetWindowPos(h,nullptr,x,y,width,height,SWP_NOZORDER|SWP_NOACTIVATE);
trayUpdate();if(tick(trayOpts[2])||wcsstr(GetCommandLineW(),L" --tray-start")){if(tick(trayOpts[0])&&trayReady)trayHide();else ShowWindow(h,SW_SHOWMINNOACTIVE);}else ShowWindow(h,show);MSG msg;while(GetMessageW(&msg,nullptr,0,0)>0){HWND dialog=nullptr;for(HWND candidate:{nasSettings,settings,h})if(candidate&&IsWindowVisible(candidate)&&(msg.hwnd==candidate||IsChild(candidate,msg.hwnd))){dialog=candidate;break;}if(!dialog||!IsDialogMessageW(dialog,&msg)){TranslateMessage(&msg);DispatchMessageW(&msg);}}return 0;}
