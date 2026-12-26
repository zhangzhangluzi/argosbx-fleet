// Isolated App Store core. Accept ONLY an array of routing rules. No TUN, API
// TCP port, data listeners, credentials, remote endpoints or profile writes.
#import <Foundation/Foundation.h>
#import <unistd.h>
extern BOOL ClashSetup(id, NSError **);
extern id ClashNewService(id, NSError **);
extern NSString *ClashAPIPath(void);
@interface IsolatedPlatform : NSObject
@end
@interface NSObject (ClashService)
- (BOOL)start:(NSString *)yaml error:(NSError **)error;
- (BOOL)close:(NSError **)error;
@end
@implementation IsolatedPlatform
- (BOOL)underNetworkExtension {return YES;}
- (BOOL)usePlatformAutoDetectInterfaceControl {return NO;}
- (BOOL)autoDetectInterfaceControl:(int)fd error:(NSError **)err {return NO;}
- (BOOL)startDefaultInterfaceMonitor:(id)listener error:(NSError **)err {return YES;}
- (BOOL)closeDefaultInterfaceMonitor:(id)listener error:(NSError **)err {return YES;}
- (BOOL)openTun:(id)options ret0_:(int *)fd error:(NSError **)err {return NO;}
- (void)tunFailed:(NSString *)reason {}
- (void)writeLog:(NSString *)message {}
- (id)getInterfaces:(NSError **)err {return self;}
- (BOOL)hasNext {return NO;}
- (int)len {return 0;}
- (id)next {return nil;}
@end
int main(void) {
 @autoreleasepool {
    char *line=NULL;
    size_t cap=0;
    ssize_t size=getline(&line,&cap,stdin);
    if(size<1)return 2;
    id rules=[NSJSONSerialization JSONObjectWithData:[NSData dataWithBytesNoCopy:line length:size freeWhenDone:YES] options:0 error:nil];
    if(![rules isKindOfClass:NSArray.class])return 3;
    for(id r in rules) if(![r isKindOfClass:NSString.class])return 3;
    NSDictionary *cfg=@{@"mode":@"rule",@"log-level":@"silent",@"allow-lan":@NO,
        @"tun":@{@"enable":@NO},@"proxy-groups":@[@{@"name":@"Minos",@"type":@"select",@"proxies":@[@"REJECT"]}],@"rules":rules};
    NSString *yaml=[[NSString alloc] initWithData:[NSJSONSerialization dataWithJSONObject:cfg options:NSJSONWritingWithoutEscapingSlashes error:nil] encoding:NSUTF8StringEncoding];
    NSString *root=NSFileManager.defaultManager.currentDirectoryPath;
    if(![root.lastPathComponent hasPrefix:@"t1-rule-"])return 4;
    NSError *error=nil;
    id options=[NSClassFromString(@"ClashSetupOptions") new];
    for(NSString *key in @[@"basePath",@"workingPath",@"tempPath"])
        [options setValue:root forKey:key];
    [options setValue:@"macosPacketTunnel" forKey:@"runtimeProfile"];
    if(!ClashSetup(options,&error)||error)return 5;
    if(![ClashAPIPath() isEqualToString:[root stringByAppendingPathComponent:@"clash.sock"]])return 6;
    id service=ClashNewService([IsolatedPlatform new],&error);
    if(!service||error)return 7;
    if(![service start:yaml error:&error]||error){fprintf(stderr,"error %s\n",error.localizedDescription.UTF8String);return 8;}
    puts("READY");fflush(stdout);
    getchar();
    [service close:&error];
    return error?9:0;
 }
}
