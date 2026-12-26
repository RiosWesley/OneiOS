// SPDX-License-Identifier: BSD-2-Clause-Patent
//
// Where the store sign-in goes, and the one repeat it gets. Clients that work today do not agree on the address's last
// slash (blacktop/ipsw and ipatool forks write it, tiann/iauth does not) and Apple's front door answers a refusal with
// an empty body, so the repeat uses the other spelling. Over HTTP/3 that front door answers the sign-in with a 301, and
// over HTTP/2 the same request reaches the store, so the sign-in is kept off HTTP/3.

#if defined(__APPLE__) && defined(__OBJC__)

#import "OneiOSStoreSignIn.h"

#import <dispatch/dispatch.h>
#import <dlfcn.h>
#import <objc/message.h>
#import <stdlib.h>
#import <string.h>

#import "OneiOSCompatLogic.h"
#import "OneiOSSignInAnswer.h"
#import "OneiOSSignInCompat.h"

@protocol OneiOSStoreSession <NSObject>
- (id)dataTaskPromiseWithRequest:(id)request;
@end

@protocol OneiOSStorePromise <NSObject>
- (void)addFinishBlock:(void (^)(id result, NSError *error))block;
@end

namespace {

NSString *const kRepeated = @"org.oneios.store-signin.repeated";

id property(id object, NSString *name) {
  return [object respondsToSelector:NSSelectorFromString(name)] ? [object valueForKey:name] : nil;
}

// void (^)(id, id): a block of any other shape must not be replaced by ours.
BOOL takes_result_and_error(id block) {
  static const char *(*signature_of)(void *) =
      reinterpret_cast<const char *(*)(void *)>(dlsym(RTLD_DEFAULT, "_Block_signature"));
  const char *types = signature_of ? signature_of((__bridge void *)block) : NULL;
  NSMethodSignature *signature = types ? [NSMethodSignature signatureWithObjCTypes:types] : nil;
  return signature.numberOfArguments == 3 && signature.methodReturnType[0] == 'v' &&
         [signature getArgumentTypeAtIndex:1][0] == '@' && [signature getArgumentTypeAtIndex:2][0] == '@';
}

NSMutableURLRequest *repeat_of(NSURLRequest *request) {
  NSURLComponents *address = [NSURLComponents componentsWithURL:request.URL resolvingAgainstBaseURL:NO];
  NSString *path = address.path;
  address.path = [path hasSuffix:@"/"] ? [path substringToIndex:path.length - 1] : [path stringByAppendingString:@"/"];
  NSMutableURLRequest *repeat = [request mutableCopy];
  repeat.URL = address.URL;
  [NSURLProtocol setProperty:@YES forKey:kRepeated inRequest:repeat];
  // The one-time password may have run out during the wait.
  NSDictionary *machine = [repeat valueForHTTPHeaderField:@"X-Apple-AMD"] ? oneios_signin_store_amd_headers() : nil;
  for (NSString *name in machine) [repeat setValue:machine[name] forHTTPHeaderField:name];
  return repeat;
}

IMP g_orig_session;
BOOL g_h_session;

id hook_session(id self, SEL _cmd, id configuration, id delegate, id queue) {
  static const SEL set = sel_registerName("set_allowsHTTP3:");
  id own = [configuration copy];
  if ([own respondsToSelector:set]) reinterpret_cast<void (*)(id, SEL, BOOL)>(objc_msgSend)(own, set, NO);
  return reinterpret_cast<id (*)(id, SEL, id, id, id)>(g_orig_session)(self, _cmd, own, delegate, queue);
}

}  // namespace

BOOL oneios_store_signin_activate(NSError **error) {
  static const char *const kArgs[] = {"@", ":", "@", "@", "@"};
  const char *name = getprogname();
  if (!name || strcmp(name, "accountsd")) return YES;
  return oneios_signin_replace_method(object_getClass([NSURLSession class]),
                                      "sessionWithConfiguration:delegate:delegateQueue:", "@", kArgs, 5,
                                      reinterpret_cast<IMP>(hook_session), &g_orig_session, &g_h_session,
                                      @"+[NSURLSession sessionWithConfiguration:delegate:delegateQueue:]", error);
}

NSURL *oneios_store_signin_url(NSURL *plain) { return [plain URLByAppendingPathComponent:@"fast" isDirectory:YES]; }

id oneios_store_signin_completion(id session, id request, id completionHandler) {
  NSURL *url = [request isKindOfClass:[NSURLRequest class]] ? [request URL] : nil;
  if (!completionHandler || !oneios_store_is_signin_url_c(url.host.UTF8String, url.path.UTF8String) ||
      !takes_result_and_error(completionHandler))
    return completionHandler;
  void (^done)(id, id) = [completionHandler copy];
  const BOOL may_repeat = ![NSURLProtocol propertyForKey:kRepeated inRequest:request] &&
                          [session respondsToSelector:@selector(dataTaskPromiseWithRequest:)];
  NSURLRequest *sent = [request copy];
  return [^(id result, id error) {
    id response = property(result, @"response");
    oneios_signin_note_answer(@"store sign-in", response, property(result, @"data"), error);
    const int delay = may_repeat && error ? oneios_store_signin_repeat_delay_c(oneios_answer_status(response, error)) : -1;
    if (delay < 0) {
      done(result, error);
      return;
    }
    oneios_signin_note([NSString stringWithFormat:@"store sign-in: one more request in %d s", delay]);
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, delay * static_cast<int64_t>(NSEC_PER_SEC)),
                   dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
                     id<OneiOSStorePromise> promise = [session dataTaskPromiseWithRequest:repeat_of(sent)];
                     if (![promise respondsToSelector:@selector(addFinishBlock:)]) {
                       done(result, error);
                       return;
                     }
                     // The promise only holds the session weakly.
                     __block id kept = session;
                     [promise addFinishBlock:^(id again, NSError *failure) {
                       (void)kept;
                       kept = nil;
                       done(again, failure);
                     }];
                   });
  } copy];
}

#endif /* __APPLE__ && __OBJC__ */
