#pragma once
#include <string>
#include <vector>
#include <map>
#include <stdexcept>
#include <initializer_list>
#include <type_traits>
#include <cctype>
#include <utility>
// Small project-local JSON value and recursive parser.
class json {
 enum Kind { Null, Bool, Number, String, Object, Array } kind=Null;
 std::string s; bool b=false; std::map<std::string,json> o; std::vector<json> a;
 static void fail(){throw std::runtime_error("Invalid JSON");}
 static void utf8(std::string& r,unsigned c){if(c<128)r+=char(c);else if(c<2048){r+=char(192|(c>>6));r+=char(128|(c&63));}else if(c<65536){r+=char(224|(c>>12));r+=char(128|((c>>6)&63));r+=char(128|(c&63));}else{r+=char(240|(c>>18));r+=char(128|((c>>12)&63));r+=char(128|((c>>6)&63));r+=char(128|(c&63));}}
 static std::string quote(const std::string& x){std::string r="\"";const char*h="0123456789abcdef";for(unsigned char c:x){if(c=='"'||c=='\\'){r+='\\';r+=char(c);}else if(c<32){r+="\\u00";r+=h[c>>4];r+=h[c&15];}else r+=char(c);}return r+'"';}
 struct Parser {const std::string& t;size_t i=0;void ws(){while(i<t.size()&&(t[i]==' '||t[i]=='\r'||t[i]=='\n'||t[i]=='\t'))++i;} bool eat(char c){ws();if(i<t.size()&&t[i]==c){++i;return true;}return false;} unsigned hex(){unsigned n=0;for(int k=0;k<4;++k){if(i==t.size())fail();char c=t[i++];int v=c>='0'&&c<='9'?c-'0':c>='a'&&c<='f'?c-'a'+10:c>='A'&&c<='F'?c-'A'+10:-1;if(v<0)fail();n=n*16+v;}return n;}
 std::string str(){if(!eat('"'))fail();std::string r;while(i<t.size()){unsigned char c=t[i++];if(c=='"')return r;if(c<32)fail();if(c!='\\'){r+=char(c);continue;}if(i==t.size())fail();switch(t[i++]){case '"':r+='"';break;case '\\':r+='\\';break;case '/':r+='/';break;case 'b':r+='\b';break;case 'f':r+='\f';break;case 'n':r+='\n';break;case 'r':r+='\r';break;case 't':r+='\t';break;case 'u':{unsigned n=hex();if(n>=0xd800&&n<=0xdbff){if(t.compare(i,2,"\\u"))fail();i+=2;unsigned l=hex();if(l<0xdc00||l>0xdfff)fail();n=0x10000+((n-0xd800)<<10)+(l-0xdc00);}else if(n>=0xdc00&&n<=0xdfff)fail();utf8(r,n);break;}default:fail();}}fail();return {};}
 bool digit(){return i<t.size()&&t[i]>='0'&&t[i]<='9';}
 json val(int d){if(d>100)fail();ws();if(i==t.size())fail();if(t[i]=='"')return str();if(eat('{')){json j=object();if(eat('}'))return j;do{auto k=str();if(!eat(':'))fail();j[k]=val(d+1);}while(eat(','));if(!eat('}'))fail();return j;}if(eat('[')){json j=array({});if(eat(']'))return j;do{j.push_back(val(d+1));}while(eat(','));if(!eat(']'))fail();return j;}if(t.compare(i,4,"true")==0){i+=4;return json(true);}if(t.compare(i,5,"false")==0){i+=5;return json(false);}if(t.compare(i,4,"null")==0){i+=4;return json();}size_t start=i;if(t[i]=='-')++i;if(!digit())fail();if(t[i]=='0')++i;else while(digit())++i;if(i<t.size()&&t[i]=='.'){++i;if(!digit())fail();while(digit())++i;}if(i<t.size()&&(t[i]=='e'||t[i]=='E')){++i;if(i<t.size()&&(t[i]=='+'||t[i]=='-'))++i;if(!digit())fail();while(digit())++i;}json j;j.kind=Number;j.s=t.substr(start,i-start);return j;}
 };
 public:
 json()=default;json(bool v):kind(Bool),b(v){} json(long long v):kind(Number),s(std::to_string(v)){} json(const std::string& v):kind(String),s(v){} json(const char*v):json(std::string(v)){}
 static json object(){json j;j.kind=Object;return j;}static json array(std::initializer_list<json> x={}){json j;j.kind=Array;j.a=x;return j;}
 static json parse(const std::string& t){Parser p{t};auto j=p.val(0);p.ws();if(p.i!=t.size())fail();return j;}
 bool contains(const std::string& k)const{return kind==Object&&o.count(k);}
 json& operator[](const std::string& k){if(kind!=Object)fail();return o[k];}const json& at(const std::string& k)const{return o.at(k);}
 template<class T>T get()const{if constexpr(std::is_same_v<T,std::string>){if(kind!=String)fail();return s;}else if constexpr(std::is_same_v<T,bool>){if(kind!=Bool)fail();return b;}else if constexpr(std::is_same_v<T,int>){if(kind!=Number)fail();size_t n=0;int v=std::stoi(s,&n);if(n!=s.size())fail();return v;}else{static_assert(std::is_same_v<T,json>);return *this;}}
 template<class T>T value(const std::string& k,T def)const{if(kind!=Object)return def;auto it=o.find(k);return it!=o.end()&&it->second.kind!=Null?it->second.get<T>():def;}
 bool is_object()const{return kind==Object;}bool is_string()const{return kind==String;}bool is_array()const{return kind==Array;}void push_back(json j){if(!is_array())fail();a.push_back(std::move(j));}auto begin()const{return a.begin();}auto end()const{return a.end();}
 void appendDump(std::string& r)const{switch(kind){case Null:r+="null";break;case Bool:r+=b?"true":"false";break;case Number:r+=s;break;case String:r+=quote(s);break;case Object:{r+='{';bool first=true;for(auto& p:o){if(!first)r+=',';first=false;r+=quote(p.first);r+=':';p.second.appendDump(r);}r+='}';break;}case Array:{r+='[';bool first=true;for(auto& v:a){if(!first)r+=',';first=false;v.appendDump(r);}r+=']';break;}}}
 std::string dump()const{std::string r;appendDump(r);return r;}
};
