#import "LicenseGate.h"
#import <Security/Security.h>

static NSString * const kAxmServiceName = @"com.axiom.license.gate";
static NSString * const kAxmDeviceAccount = @"device_uuid";
static NSString * const kAxmPrefKeyCode = @"axm_gate_key_code";
static NSString * const kAxmPrefExpiresAt = @"axm_gate_expires_at";
static NSString * const kAxmPrefSignature = @"axm_gate_signature";

@interface LicenseGateController : UIViewController
@property (nonatomic, copy) NSString *serverBaseURL;
@property (nonatomic, copy) void (^onFinish)(BOOL authorized, NSString * _Nullable message);
@property (nonatomic, strong) UITextField *keyInput;
@property (nonatomic, strong) UIButton *activateBtn;
@property (nonatomic, strong) UILabel *statusLabel;
@end

@implementation LicenseGateController

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor colorWithRed:0.08 green:0.09 blue:0.12 alpha:1.0];

    UILabel *titleLabel = [[UILabel alloc] init];
    titleLabel.text = @"KÍCH HOẠT LICENSE KEY";
    titleLabel.textColor = [UIColor whiteColor];
    titleLabel.font = [UIFont boldSystemFontOfSize:18];
    titleLabel.textAlignment = NSTextAlignmentCenter;

    self.keyInput = [[UITextField alloc] init];
    self.keyInput.placeholder = @"AXM-XXXX-XXXX-XXXX-XXXX";
    self.keyInput.backgroundColor = [UIColor colorWithWhite:1.0 alpha:0.1];
    self.keyInput.textColor = [UIColor whiteColor];
    self.keyInput.autocapitalizationType = UITextAutocapitalizationTypeAllCharacters;
    self.keyInput.autocorrectionType = UITextAutocapitalizationTypeNo;
    self.keyInput.borderStyle = UITextBorderStyleRoundedRect;
    self.keyInput.text = [[NSUserDefaults standardUserDefaults] stringForKey:kAxmPrefKeyCode] ?: @"";

    self.activateBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    [self.activateBtn setTitle:@"XÁC THỰC KEY" forState:UIControlStateNormal];
    [self.activateBtn setTitleColor:[UIColor blackColor] forState:UIControlStateNormal];
    self.activateBtn.backgroundColor = [UIColor colorWithRed:0.25 green:0.85 blue:0.55 alpha:1.0];
    self.activateBtn.layer.cornerRadius = 8.0;
    [self.activateBtn addTarget:self action:@selector(handleActivateTapped) forControlEvents:UIControlEventTouchUpInside];

    self.statusLabel = [[UILabel alloc] init];
    self.statusLabel.text = @"Nhập key để mở khóa ứng dụng.";
    self.statusLabel.textColor = [UIColor lightGrayColor];
    self.statusLabel.font = [UIFont systemFontOfSize:13];
    self.statusLabel.numberOfLines = 0;
    self.statusLabel.textAlignment = NSTextAlignmentCenter;

    UIStackView *stack = [[UIStackView alloc] initWithArrangedSubviews:@[titleLabel, self.keyInput, self.activateBtn, self.statusLabel]];
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 14.0;
    stack.translatesAutoresizingMaskIntoConstraints = NO;

    [self.view addSubview:stack];
    [NSLayoutConstraint activateConstraints:@[
        [stack.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor constant:24.0],
        [stack.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor constant:-24.0],
        [stack.centerYAnchor constraintEqualToAnchor:self.view.centerYAnchor],
        [self.keyInput.heightAnchor constraintEqualToConstant:44.0],
        [self.activateBtn.heightAnchor constraintEqualToConstant:46.0]
    ]];
}

- (NSString *)persistentDeviceId {
    NSDictionary *readQuery = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: kAxmServiceName,
        (__bridge id)kSecAttrAccount: kAxmDeviceAccount,
        (__bridge id)kSecReturnData: @YES,
        (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitOne
    };
    CFTypeRef result = NULL;
    if (SecItemCopyMatching((__bridge CFDictionaryRef)readQuery, &result) == errSecSuccess && result != NULL) {
        NSData *data = (__bridge_transfer NSData *)result;
        NSString *saved = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
        if (saved.length > 0) {
            return saved;
        }
    }

    NSString *vendor = [UIDevice currentDevice].identifierForVendor.UUIDString ?: [[NSUUID UUID] UUIDString];
    NSString *suffix = [[[NSUUID UUID] UUIDString] substringToIndex:8];
    NSString *created = [NSString stringWithFormat:@"%@-%@", vendor, suffix];
    NSData *payload = [created dataUsingEncoding:NSUTF8StringEncoding];

    NSDictionary *addQuery = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: kAxmServiceName,
        (__bridge id)kSecAttrAccount: kAxmDeviceAccount,
        (__bridge id)kSecValueData: payload,
        (__bridge id)kSecAttrAccessible: (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
    };
    NSDictionary *delQuery = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: kAxmServiceName,
        (__bridge id)kSecAttrAccount: kAxmDeviceAccount
    };
    SecItemDelete((__bridge CFDictionaryRef)delQuery);
    SecItemAdd((__bridge CFDictionaryRef)addQuery, NULL);
    return created;
}

- (void)handleActivateTapped {
    NSString *rawKey = [[self.keyInput.text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] uppercaseString];
    if (rawKey.length == 0) {
        self.statusLabel.text = @"Chưa nhập key.";
        return;
    }

    NSString *trimmedBase = [self.serverBaseURL stringByTrimmingCharactersInSet:[NSCharacterSet characterSetWithCharactersInString:@"/"]];
    NSURL *url = [NSURL URLWithString:[NSString stringWithFormat:@"%@/v1/verify", trimmedBase]];
    if (!url) {
        self.statusLabel.text = @"URL server không hợp lệ.";
        return;
    }

    self.activateBtn.enabled = NO;
    self.statusLabel.text = @"Đang xác thực với server...";

    NSDictionary *bodyDict = @{
        @"key_code": rawKey,
        @"device_id": [self persistentDeviceId]
    };
    NSData *bodyData = [NSJSONSerialization dataWithJSONObject:bodyDict options:0 error:nil];

    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:url];
    req.HTTPMethod = @"POST";
    req.timeoutInterval = 10.0;
    req.HTTPBody = bodyData;
    [req setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];

    NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
    NSURLSession *session = [NSURLSession sessionWithConfiguration:cfg];

    __weak typeof(self) weakSelf = self;
    [[session dataTaskWithRequest:req completionHandler:^(NSData * _Nullable data, NSURLResponse * _Nullable response, NSError * _Nullable error) {
        dispatch_async(dispatch_get_main_queue(), ^{
            __strong typeof(weakSelf) strongSelf = weakSelf;
            if (!strongSelf) return;
            strongSelf.activateBtn.enabled = YES;

            if (error != nil || data == nil) {
                strongSelf.statusLabel.text = [NSString stringWithFormat:@"Lỗi mạng: %@", error.localizedDescription ?: @"Không rõ"];
                return;
            }

            NSHTTPURLResponse *http = (NSHTTPURLResponse *)response;
            NSDictionary *json = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];

            if (http.statusCode != 200) {
                NSString *detail = [json[@"detail"] isKindOfClass:[NSString class]] ? json[@"detail"] : [NSString stringWithFormat:@"HTTP %ld", (long)http.statusCode];
                strongSelf.statusLabel.text = [NSString stringWithFormat:@"Từ chối: %@", detail];
                return;
            }

            BOOL valid = [json[@"valid"] respondsToSelector:@selector(boolValue)] ? [json[@"valid"] boolValue] : NO;
            NSString *signature = [json[@"signature"] isKindOfClass:[NSString class]] ? json[@"signature"] : @"";
            long long expiresAt = [json[@"expires_at"] respondsToSelector:@selector(longLongValue)] ? [json[@"expires_at"] longLongValue] : 0;

            if (!valid || signature.length == 0 || expiresAt <= 0) {
                strongSelf.statusLabel.text = @"Dữ liệu xác thực không hợp lệ.";
                return;
            }

            NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
            [defaults setObject:rawKey forKey:kAxmPrefKeyCode];
            [defaults setObject:@(expiresAt) forKey:kAxmPrefExpiresAt];
            [defaults setObject:signature forKey:kAxmPrefSignature];
            [defaults synchronize];

            strongSelf.statusLabel.text = @"Kích hoạt thành công!";
            if (strongSelf.onFinish) {
                strongSelf.onFinish(YES, @"OK");
            }
        });
    }] resume];
}

@end

@implementation LicenseGate

+ (BOOL)hasActiveCachedKey {
    NSUserDefaults *defaults = [NSUserDefaults standardUserDefaults];
    long long expiresAt = [[defaults objectForKey:kAxmPrefExpiresAt] longLongValue];
    NSString *sig = [defaults stringForKey:kAxmPrefSignature] ?: @"";
    long long now = (long long)[[NSDate date] timeIntervalSince1970];
    return (expiresAt > now) && (sig.length > 0);
}

+ (void)presentGateOnWindow:(UIWindow *)window
         withServerBaseURL:(NSString *)baseURLString
                completion:(void (^)(BOOL authorized, NSString * _Nullable message))completion {
    LicenseGateController *vc = [[LicenseGateController alloc] init];
    vc.serverBaseURL = baseURLString;
    vc.onFinish = completion;
    window.rootViewController = vc;
    [window makeKeyAndVisible];
}

@end
