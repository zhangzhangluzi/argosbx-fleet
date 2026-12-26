// Parse a trusted YAML via the installed macOS Clash framework in a disposable directory.
// Keep the app, packet tunnel, active profile, and controller completely separate.
#import <Foundation/Foundation.h>

extern BOOL ClashCheckConfig(NSString *, NSError **);
extern BOOL ClashValidateConfigShape(NSString *, NSError **);
extern BOOL ClashSetup(id, NSError **);

int main(void) {
    @autoreleasepool {
        NSData *data = [[NSFileHandle fileHandleWithStandardInput] readDataToEndOfFile];
        NSString *yaml = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
        if (yaml.length == 0) return 1;
        NSString *root = [NSTemporaryDirectory() stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
        NSFileManager *files = NSFileManager.defaultManager;
        if (![files createDirectoryAtPath:root withIntermediateDirectories:NO
                              attributes:@{NSFilePosixPermissions:@0700} error:NULL]) return 5;
        @try {
            NSError *error = nil;
            id options = [NSClassFromString(@"ClashSetupOptions") new];
            for (NSString *key in @[@"basePath", @"workingPath", @"tempPath"]) {
                [options setValue:root forKey:key];
            }
            [options setValue:@YES forKey:@"disablePersistentCache"];
            if (!ClashSetup(options, &error) || error) return 4;
            if (!ClashValidateConfigShape(yaml, &error) || error) return 2;
            if (!ClashCheckConfig(yaml, &error) || error) return 3;
            puts("App Store shape and kernel OK");
            return 0;
        } @finally {
            [files removeItemAtPath:root error:NULL];
        }
    }
}
