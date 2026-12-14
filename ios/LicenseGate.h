#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

@interface LicenseGate : NSObject

+ (void)presentGateOnWindow:(UIWindow *)window
         withServerBaseURL:(NSString *)baseURLString
                completion:(void (^)(BOOL authorized, NSString * _Nullable message))completion;

+ (BOOL)hasActiveCachedKey;

@end

NS_ASSUME_NONNULL_END
