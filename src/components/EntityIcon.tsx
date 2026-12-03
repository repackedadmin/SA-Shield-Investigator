import {
  AtSign,
  Banknote,
  BookOpen,
  Building2,
  Cloud,
  Cpu,
  Database,
  FileText,
  Fingerprint,
  Flag,
  Flame,
  Globe,
  HardDrive,
  Image,
  Landmark,
  Link2,
  Lock,
  Mail,
  MessageCircle,
  MessageSquare,
  Network,
  Phone,
  Scale,
  Send,
  Server,
  Shield,
  Skull,
  User,
  Wallet,
} from 'lucide-react';
import { ENTITY_TYPE_CATALOG, EntityTypeCode } from '../types/investigation';

interface Props {
  type: EntityTypeCode;
  className?: string;
}

export function EntityIcon({ type, className = 'w-4 h-4' }: Props) {
  const iconKey = ENTITY_TYPE_CATALOG[type]?.iconKey || 'shield';
  switch (iconKey) {
    case 'shield': return <Shield className={className} />;
    case 'flame': return <Flame className={className} />;
    case 'user': return <User className={className} />;
    case 'skull': return <Skull className={className} />;
    case 'building': return <Building2 className={className} />;
    case 'globe': return <Globe className={className} />;
    case 'network': return <Network className={className} />;
    case 'link': return <Link2 className={className} />;
    case 'server': return <Server className={className} />;
    case 'cpu': return <Cpu className={className} />;
    case 'cloud': return <Cloud className={className} />;
    case 'book': return <BookOpen className={className} />;
    case 'database': return <Database className={className} />;
    case 'harddrive': return <HardDrive className={className} />;
    case 'lock': return <Lock className={className} />;
    case 'mail': return <Mail className={className} />;
    case 'phone': return <Phone className={className} />;
    case 'message': return <MessageSquare className={className} />;
    case 'messagecircle': return <MessageCircle className={className} />;
    case 'send': return <Send className={className} />;
    case 'at': return <AtSign className={className} />;
    case 'landmark': return <Landmark className={className} />;
    case 'wallet': return <Wallet className={className} />;
    case 'banknote': return <Banknote className={className} />;
    case 'filetext': return <FileText className={className} />;
    case 'image': return <Image className={className} />;
    case 'fingerprint': return <Fingerprint className={className} />;
    case 'flag': return <Flag className={className} />;
    case 'scale': return <Scale className={className} />;
    default: return <Shield className={className} />;
  }
}
