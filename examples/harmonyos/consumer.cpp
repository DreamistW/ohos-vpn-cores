// Copyright (c) 2026 DreamistW <yume.w@outlook.com>
// SPDX-License-Identifier: MIT
#include "napi/native_api.h"
#include "libvpncore.h"
#include <string>
#include <vector>
#include <cstring>
#include <cerrno>
#include <sys/socket.h>
#include <sys/time.h>
#include <arpa/inet.h>
#include <unistd.h>

// Native 边界只返回状态；私钥生成后仅在扩展进程内存中传递。
static napi_value text(napi_env env, const std::string &value) {
    napi_value out; napi_create_string_utf8(env,value.c_str(),value.size(),&out); return out;
}
static std::string read(napi_env env,napi_value value) {
    size_t length=0; napi_get_value_string_utf8(env,value,nullptr,0,&length);
    std::vector<char> bytes(length+1); napi_get_value_string_utf8(env,value,bytes.data(),bytes.size(),&length);
    return std::string(bytes.data(),length);
}
static napi_value generate(napi_env env,napi_callback_info) {
    char secret[64]={}, publicKey[64]={};
    if(TsnetWireGuardGenerateKeyPair(secret,sizeof(secret),publicKey,sizeof(publicKey))!=0) {
        napi_throw_error(env,nullptr,"key generation failed"); return nullptr;
    }
    auto result=text(env,std::string(secret)+"|"+publicKey);
    volatile char *clear=secret; for(size_t i=0;i<sizeof(secret);++i)clear[i]=0;
    return result;
}
static napi_value start(napi_env env,napi_callback_info info) {
    napi_value args[6]; size_t count=6; int32_t fd=0;
    napi_get_cb_info(env,info,&count,args,nullptr,nullptr);
    if(count!=6 || napi_get_value_int32(env,args[0],&fd)!=napi_ok) {
        napi_throw_type_error(env,nullptr,"start expects fd, keys, endpoint, routes, keepalive");return nullptr;
    }
    auto secret=read(env,args[1]); auto peer=read(env,args[2]); auto endpoint=read(env,args[3]); auto routes=read(env,args[4]);
    int32_t keepalive=5; napi_get_value_int32(env,args[5],&keepalive); char out[1024]={};
    const int code=TsnetWireGuardStart(fd,1280,secret.data(),peer.data(),const_cast<char*>(""),endpoint.data(),routes.data(),keepalive,out,sizeof(out));
    volatile char *clear=secret.data();for(size_t i=0;i<secret.size();++i)clear[i]=0;
    if(code){napi_throw_error(env,nullptr,"core start failed");return nullptr;}
    return text(env,out);
}
static napi_value status(napi_env env,napi_callback_info) {char out[1024]={};TsnetWireGuardStatus(out,sizeof(out));return text(env,out);}
static napi_value identity(napi_env env,napi_callback_info) {char out[1024]={};TsnetGetWireGuardIdentity(out,sizeof(out));return text(env,out);}
static napi_value stop(napi_env env,napi_callback_info) {TsnetWireGuardStop();return text(env,"stopped");}

struct Probe {std::string host,token,result;int port=0;napi_deferred deferred;napi_async_work work;};
// 真实 TCP 数据探针在线程池执行，避免阻塞 UI 线程；仅接受显式 IPv4 和有限数据。
static napi_value probe(napi_env env,napi_callback_info info) {
    napi_value args[3];size_t count=3;napi_get_cb_info(env,info,&count,args,nullptr,nullptr);
    if(count!=3){napi_throw_type_error(env,nullptr,"probe expects host, port and token");return nullptr;}
    auto *job=new Probe;job->host=read(env,args[0]);job->token=read(env,args[2]);napi_get_value_int32(env,args[1],&job->port);
    napi_value promise,name;napi_create_promise(env,&job->deferred,&promise);napi_create_string_utf8(env,"core-probe",NAPI_AUTO_LENGTH,&name);
    napi_create_async_work(env,nullptr,name,[](napi_env,void *raw){
        auto &p=*static_cast<Probe*>(raw);p.result="FAIL";
        sockaddr_in address{};address.sin_family=AF_INET;address.sin_port=htons(p.port);
        if(p.port<1||p.port>65535||p.token.empty()||p.token.size()>512||inet_pton(AF_INET,p.host.c_str(),&address.sin_addr)!=1)return;
        int fd=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0);if(fd<0)return;
        timeval limit{4,0};setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&limit,sizeof(limit));setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&limit,sizeof(limit));
        if(connect(fd,reinterpret_cast<sockaddr*>(&address),sizeof(address))==0){
            size_t sent=0,received=0;std::string reply(p.token.size(),'\0');
            while(sent<p.token.size()){ssize_t n=send(fd,p.token.data()+sent,p.token.size()-sent,MSG_NOSIGNAL);if(n<=0)break;sent+=n;}
            while(received<reply.size()){ssize_t n=recv(fd,reply.data()+received,reply.size()-received,0);if(n<=0)break;received+=n;}
            if(sent==p.token.size()&&received==reply.size()&&reply==p.token)p.result="PASS";
        }
        close(fd);
    },[](napi_env env,napi_status,void *raw){auto *p=static_cast<Probe*>(raw);napi_resolve_deferred(env,p->deferred,text(env,p->result));napi_delete_async_work(env,p->work);delete p;},job,&job->work);
    napi_queue_async_work(env,job->work);return promise;
}
static napi_value init(napi_env env,napi_value exports){
    napi_property_descriptor methods[]={
        {"generate",nullptr,generate,nullptr,nullptr,nullptr,napi_default,nullptr},
        {"start",nullptr,start,nullptr,nullptr,nullptr,napi_default,nullptr},
        {"status",nullptr,status,nullptr,nullptr,nullptr,napi_default,nullptr},
        {"identity",nullptr,identity,nullptr,nullptr,nullptr,napi_default,nullptr},
        {"stop",nullptr,stop,nullptr,nullptr,nullptr,napi_default,nullptr},
        {"probe",nullptr,probe,nullptr,nullptr,nullptr,napi_default,nullptr}};
    napi_define_properties(env,exports,sizeof(methods)/sizeof(methods[0]),methods);return exports;
}
static napi_module module={1,0,nullptr,init,"consumer",nullptr,{0}};
extern "C" __attribute__((constructor)) void registerConsumer(){napi_module_register(&module);}
