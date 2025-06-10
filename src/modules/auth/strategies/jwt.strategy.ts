import type { ConfigKeyPaths, ISecurityConfig } from '~/config'
import { Injectable, Logger } from '@nestjs/common'
import { ConfigService } from '@nestjs/config'

import { PassportStrategy } from '@nestjs/passport'

import { ExtractJwt, Strategy } from 'passport-jwt'

import { AuthStrategy } from '../auth.constant'

@Injectable()
export class JwtStrategy extends PassportStrategy(Strategy, AuthStrategy.JWT) {
  private logger = new Logger(JwtStrategy.name)

  constructor(
    private readonly configService: ConfigService<ConfigKeyPaths>,
  ) {
    const securityConfig = configService.get<ISecurityConfig>('security')
    const secret = securityConfig?.jwtSecret || process.env.JWT_SECRET

    if (!secret) {
      const errorMsg
        = 'JWT_SECRET is not configured. Please set JWT_SECRET in your environment variables or .env file'
      console.error(errorMsg)
      throw new Error(errorMsg)
    }

    super({
      jwtFromRequest: ExtractJwt.fromAuthHeaderAsBearerToken(),
      ignoreExpiration: false,
      secretOrKey: secret,
    })

    this.logger.debug(`JwtStrategy initialized with secret: ${secret.substring(0, 3)}...`)
  }

  async validate(payload: IAuthUser) {
    return payload
  }
}
